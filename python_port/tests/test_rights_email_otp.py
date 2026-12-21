"""Rights portal login: email OTP through the OTP API, and the login method in the token."""

import jwt
from dpdpcms_py.kernel import principal_otp, security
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
