"""Rights portal login: email OTP through the OTP API, and the login method in the token."""

import json

import jwt
import pytest
from dpdpcms_py.kernel import otp_api, principal_otp, security
from dpdpcms_py.kernel.errors import ApiError
from tests.test_defect_fixes import FID, otp_store  # noqa: F401 (fixture)
from tests.test_p17_remediation import _login, _request, otp  # noqa: F401 (fixture)


def _claims(token):
    return jwt.decode(token, options={"verify_signature": False})


# ---- the login token says how the login was verified ---------------------------------------


def test_principal_token_without_a_method_has_no_claim():
    assert "login_method" not in _claims(security.principal_token(FID, "asha"))


def test_dummy_login_token_says_dummy(otp, monkeypatch):  # noqa: F811 (the imported fixture)
    store, _ = otp
    store.mode = "DUMMY_OTP"
    monkeypatch.setattr(principal_otp, "dummy_allowed", lambda: True)
    assert _claims(_login(principal_otp.DUMMY_CODE)["token"])["login_method"] == "DUMMY_OTP"


def test_webhook_email_login_token_says_email(otp):  # noqa: F811
    store, _ = otp
    _request()
    assert _claims(_login(store.last_code)["token"])["login_method"] == "EMAIL_OTP"


# ---- the OTP API client ---------------------------------------------------------------------


class FakeOtpApi:
    """Stands in for netutil.post_json; records calls, replays queued answers."""

    def __init__(self):
        self.calls = []
        self.answers = []

    def answer(self, status, body):
        self.answers.append((status, body if isinstance(body, str) else json.dumps(body)))

    def __call__(self, url, payload, headers=None, timeout=15):
        self.calls.append({"url": url, "payload": payload, "headers": headers, "timeout": timeout})
        return self.answers.pop(0)


@pytest.fixture
def api(monkeypatch):
    fake = FakeOtpApi()
    monkeypatch.setattr(otp_api, "_config", lambda: ("https://otp.example.org", "k-123", 20))
    monkeypatch.setattr(otp_api, "post_json", fake)
    return fake


@pytest.mark.parametrize(
    "base,key,expected", [("https://o.example", "k", True), ("https://o.example", "", False), ("", "k", False)]
)
def test_configured_needs_base_and_key(monkeypatch, base, key, expected):
    monkeypatch.setattr(otp_api, "_config", lambda: (base, key, 20))
    assert otp_api.configured() is expected


def test_send_posts_name_email_ip_and_key(api):
    api.answer(201, {"otp_request_id": "r-1", "expires_in_sec": 600, "masked_email": "as***@example.com"})
    assert otp_api.send("asha@example.com", "203.0.113.7") == {"otp_request_id": "r-1", "expires_in_sec": 600}
    call = api.calls[0]
    assert call["url"] == "https://otp.example.org/otp/send"
    assert call["payload"] == {"full_name": "User", "email": "asha@example.com", "client_ip": "203.0.113.7"}
    assert call["headers"] == {"X-API-Key": "k-123"}
    assert call["timeout"] == 20


@pytest.mark.parametrize("ip", [None, "unknown", ""])
def test_send_leaves_out_an_unusable_ip(api, ip):
    api.answer(201, {"otp_request_id": "r-1", "expires_in_sec": 600})
    otp_api.send("asha@example.com", ip)
    assert "client_ip" not in api.calls[0]["payload"]


def test_verify_returns_the_verified_email(api):
    api.answer(200, {"session_token": "s", "email": "asha@example.com", "full_name": "User"})
    assert otp_api.verify("r-1", "123456", "203.0.113.7") == "asha@example.com"
    assert api.calls[0]["url"] == "https://otp.example.org/otp/verify"
    assert api.calls[0]["payload"] == {"otp_request_id": "r-1", "otp": "123456", "client_ip": "203.0.113.7"}


@pytest.mark.parametrize(
    "status,body,expected_status,expected_message",
    [
        (400, {"error_code": "OTP_INVALID", "attempts_left": 2}, 401, "Incorrect code. 2 attempts left."),
        (410, {"error_code": "OTP_EXPIRED"}, 401, "This code is no longer valid. Request a new one."),
        (404, {"error_code": "OTP_REQUEST_NOT_FOUND"}, 401, "This code is no longer valid. Request a new one."),
        (409, {"error_code": "OTP_ALREADY_USED"}, 401, "This code is no longer valid. Request a new one."),
        (
            423,
            {"error_code": "LOCKED", "retry_after_sec": 1741},
            429,
            "Too many wrong attempts. Try again in 30 minutes.",
        ),
        (429, {"error_code": "RATE_LIMITED", "retry_after_sec": 90}, 429, "Too many code requests. Try again later."),
        (400, {"error_code": "VALIDATION_ERROR"}, 400, "Enter a valid email address."),
        (503, {"error_code": "EMAIL_SEND_FAILED"}, 503, "The code could not be sent. Try again later."),
        (401, {"detail": "Invalid or missing API key"}, 503, "Login is not available right now."),
        (None, "timed out", 503, "Login is not available right now."),
        (500, "<html>oops</html>", 503, "Login is not available right now."),
        (200, {"session_token": "s"}, 503, "Login is not available right now."),
        (200, "not json", 503, "Login is not available right now."),
    ],
)
def test_verify_maps_every_failure(api, status, body, expected_status, expected_message):
    api.answer(status, body)
    with pytest.raises(ApiError) as err:
        otp_api.verify("r-1", "123456", None)
    assert (err.value.status, err.value.message) == (expected_status, expected_message)


def test_send_without_a_request_id_is_a_503(api):
    api.answer(201, {"expires_in_sec": 600})
    with pytest.raises(ApiError) as err:
        otp_api.send("asha@example.com", None)
    assert err.value.status == 503
