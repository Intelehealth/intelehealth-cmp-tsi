"""Handoff from the privacy dashboard to the rights request form: whose token is this?"""

from pathlib import Path

import pytest
from dpdpcms_py import main
from dpdpcms_py.kernel import security
from dpdpcms_py.kernel.errors import ApiError
from dpdpcms_py.modules.user_dashboard.session import PrincipalService
from tests.test_defect_fixes import FID, _ctx

USER = "asha@example.com"


def _identity_ctx(token=None, **payload):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return _ctx("client", "principal", "get_principal_identity", payload, headers=headers)


def _ask(token, **payload):
    ctx = _identity_ctx(token, **payload)
    main._authenticate(ctx)
    return PrincipalService().get_principal_identity(ctx)


@pytest.mark.parametrize("method", ["EMAIL_OTP", "MOBILE_OTP", "DUMMY_OTP"])
def test_identity_names_the_principal_and_the_login_method(method):
    assert _ask(security.principal_token(FID, USER, login_method=method)) == {
        "user_id": USER,
        "fiduciary_id": FID,
        "login_method": method,
    }


def test_token_without_a_method_reads_unknown():
    assert _ask(security.principal_token(FID, USER))["login_method"] == "UNKNOWN"


def test_identity_is_the_tokens_own_not_the_bodys():
    with pytest.raises(ApiError) as err:
        _ask(security.principal_token(FID, USER, login_method="EMAIL_OTP"), user_id="mallory@example.com")
    assert err.value.status == 403


def test_an_api_key_is_refused(monkeypatch):
    monkeypatch.setattr(main, "api_key_valid", lambda key, secret: (True, FID, {"READ"}, None))
    ctx = _identity_ctx(None, user_id=USER)
    main._authenticate(ctx)
    with pytest.raises(ApiError) as err:
        PrincipalService().get_principal_identity(ctx)
    assert (err.value.status, err.value.message) == (403, "This function answers a principal's own token only.")


def test_an_operator_token_is_refused(monkeypatch):
    monkeypatch.setattr(main, "api_key_valid", lambda key, secret: (False, None, set(), None))
    ctx = _identity_ctx(security.token("dpo@example.com", "DPO", "DPO"))
    with pytest.raises(ApiError) as err:
        main._authenticate(ctx)
    assert err.value.status == 401


def test_no_credential_is_refused(monkeypatch):
    monkeypatch.setattr(main, "api_key_valid", lambda key, secret: (False, None, set(), None))
    with pytest.raises(ApiError) as err:
        main._authenticate(_identity_ctx(None))
    assert err.value.status == 401


def test_the_function_is_on_the_client_allow_list_as_a_read():
    assert "get_principal_identity" in main.CLIENT_ALLOWED_FUNCS
    assert main.CLIENT_FUNC_SCOPES["get_principal_identity"] == "READ"


# ---- the dashboard hands its token over ------------------------------------------------------

DASHBOARD_JS = Path(__file__).resolve().parents[2] / "web" / "rights" / "dashboard.js"


def test_dashboard_hands_the_token_over_in_a_request_body():
    text = DASHBOARD_JS.read_text(encoding="utf-8")
    assert "/dprfrm/api/session/portal" in text
    assert "JSON.stringify({ token: SESSION.token })" in text


def test_dashboard_never_puts_the_token_in_an_address():
    text = DASHBOARD_JS.read_text(encoding="utf-8")
    for bad in ("?token=", "&token=", "#token="):
        assert bad not in text


def test_the_form_tab_does_not_inherit_the_login_token():
    # A tab opened by script starts with a copy of this tab's sessionStorage, which
    # holds the login token; logout clears only the dashboard's own copy.
    text = DASHBOARD_JS.read_text(encoding="utf-8")
    body = text[text.index("async function openRightsForm()") : text.index("function handleLogout()")]
    assert "tab.sessionStorage.clear()" in body
    assert body.index("tab.sessionStorage.clear()") < body.index("tab.location")
    assert "tab.opener = null" in body


def test_the_dashboard_offers_the_rights_request_form_and_no_longer_its_own_new_request_button():
    # Requests are filed through the rights request form; the dashboard's own
    # "+ New Request" button is hidden so there is one way in.
    text = DASHBOARD_JS.read_text(encoding="utf-8")
    assert 'id="new-grievance-btn"' not in text
    assert 'data-tab-action="openRightsForm"' in text
