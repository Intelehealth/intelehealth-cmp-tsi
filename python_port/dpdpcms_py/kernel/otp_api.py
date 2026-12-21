"""Client for the OTP API that emails the rights portal's login codes.

The OTP API (served under /otp on the CMP host) generates the code, emails it
and enforces its own expiry, attempt and send limits. This module only carries
the two calls the principal login needs and turns the API's answers into the
CMP's ApiError, so a caller never sees a raw upstream status.

Every failure this module cannot name is a 503: a login must never succeed, and
must never read as "wrong code", because the OTP API is down or misconfigured.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
from typing import Any

from dpdpcms_py.kernel.config import settings
from dpdpcms_py.kernel.errors import ApiError
from dpdpcms_py.kernel.netutil import post_json

log = logging.getLogger("dpdpcms.otp_api")

# The OTP API requires a name and greets with it; the rights login has none.
FULL_NAME = "User"

_STALE_CODES = {"OTP_EXPIRED", "OTP_REQUEST_NOT_FOUND", "OTP_ALREADY_USED"}


def _config() -> tuple[str, str, int]:
    return settings.otp_api_base, settings.otp_api_key, settings.otp_api_timeout_seconds


def configured() -> bool:
    base, key, _ = _config()
    return bool(base and key)


def _unavailable(path: str, reason: str) -> ApiError:
    # Never log the key, the code or the body: the body can carry an email.
    log.error("OTP API %s unusable: %s", path, reason)
    return ApiError(503, "Service Unavailable", "Login is not available right now.")


def _failure(path: str, status: int | None, data: Any) -> ApiError:
    code = data.get("error_code") if isinstance(data, dict) else None
    if status == 400 and code == "OTP_INVALID":
        return ApiError(401, "Unauthorized", f"Incorrect code. {data.get('attempts_left')} attempts left.")
    if code in _STALE_CODES:
        return ApiError(401, "Unauthorized", "This code is no longer valid. Request a new one.")
    if code == "LOCKED":
        try:
            minutes = max(1, math.ceil(float(data.get("retry_after_sec") or 0) / 60))
        except (TypeError, ValueError):
            minutes = 1
        return ApiError(429, "Too Many Requests", f"Too many wrong attempts. Try again in {minutes} minutes.")
    if code == "RATE_LIMITED":
        return ApiError(429, "Too Many Requests", "Too many code requests. Try again later.")
    if status == 400 and code == "VALIDATION_ERROR":
        # On send the only field a person typed is the email; on verify it is the
        # code (wrong length, not digits). Not an attempt upstream, so not a 401.
        if path == "/otp/verify":
            return ApiError(400, "Bad Request", "Enter the 6-digit code from the email.")
        return ApiError(400, "Bad Request", "Enter a valid email address.")
    if code == "EMAIL_SEND_FAILED":
        return ApiError(503, "Service Unavailable", "The code could not be sent. Try again later.")
    return _unavailable(path, f"status {status}, error_code {code!r}")


def _call(path: str, payload: dict[str, Any], client_ip: str | None, ok_status: int, field: str) -> dict[str, Any]:
    """POST to the OTP API; return the parsed success body, which must carry `field`."""
    base, key, timeout = _config()
    try:
        payload["client_ip"] = str(ipaddress.ip_address(client_ip or ""))
    except ValueError:
        pass  # the OTP API rejects anything that is not an address; it then uses the proxy's
    try:
        status, body = post_json(f"{base}{path}", payload, headers={"X-API-Key": key}, timeout=timeout)
    except ValueError as exc:  # the outbound guard refused the address (allow-list, private IP)
        raise _unavailable(path, f"refused by the outbound guard: {exc}") from None
    try:
        data = json.loads(body) if body else None
    except ValueError:
        data = None
    if status != ok_status:
        raise _failure(path, status, data)
    if not isinstance(data, dict) or not data.get(field):
        raise _unavailable(path, f"status {status} without {field!r}")
    return data


def send(email: str, client_ip: str | None) -> dict[str, Any]:
    """Email a fresh code to `email`. Returns its otp_request_id and lifetime."""
    data = _call("/otp/send", {"full_name": FULL_NAME, "email": email}, client_ip, 201, "otp_request_id")
    try:
        expires = int(data.get("expires_in_sec") or 0)
    except (TypeError, ValueError):
        expires = 0
    return {"otp_request_id": str(data["otp_request_id"]), "expires_in_sec": expires}


def verify(otp_request_id: str, otp: str, client_ip: str | None) -> str:
    """Check `otp` against the request. Returns the email the code was sent to."""
    data = _call("/otp/verify", {"otp_request_id": otp_request_id, "otp": otp}, client_ip, 200, "email")
    return str(data["email"])
