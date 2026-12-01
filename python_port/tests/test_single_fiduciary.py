"""A deployment pinned to one fiduciary (SINGLE_FIDUCIARY_DOMAIN).

Every request is bound to that fiduciary after its credential is checked, and
a credential issued for another fiduciary is refused, not re-pointed.
"""

from __future__ import annotations

import pytest
from dpdpcms_py import main
from dpdpcms_py.kernel import single_fiduciary
from dpdpcms_py.kernel.context import RequestContext
from dpdpcms_py.kernel.errors import ApiError

HOME = "30974367-8965-42f1-ac10-77a16fbac4d0"
OTHER = "e150a42f-8d4a-4b7d-b65d-35f2d6c40279"


def _ctx(category="client", func="submit_grievance", payload=None, **kwargs):
    return RequestContext(
        path="/x", category=category, service="s", payload={"_func": func, **(payload or {})}, headers={}, **kwargs
    )


@pytest.fixture
def pinned(monkeypatch):
    monkeypatch.setattr(single_fiduciary, "domain", lambda: "intelehealth.org")
    monkeypatch.setattr(single_fiduciary, "fiduciary_id", lambda: HOME)


@pytest.fixture
def pinned_but_missing(monkeypatch):
    monkeypatch.setattr(single_fiduciary, "domain", lambda: "intelehealth.org")
    monkeypatch.setattr(single_fiduciary, "fiduciary_id", lambda: None)


def test_pinning_off_leaves_the_request_alone(monkeypatch):
    monkeypatch.setattr(single_fiduciary, "domain", lambda: "")
    ctx = _ctx(payload={"fiduciary_id": OTHER}, fiduciary_id=OTHER)
    main._pin_fiduciary(ctx)
    assert ctx.fiduciary_id == OTHER and ctx.payload["fiduciary_id"] == OTHER


@pytest.mark.parametrize("category", ["client", "admin"])
def test_a_credential_for_the_served_fiduciary_passes(pinned, category):
    ctx = _ctx(category=category, fiduciary_id=HOME.upper(), operator_id="op" if category == "admin" else None)
    main._pin_fiduciary(ctx)
    assert ctx.fiduciary_id == HOME and ctx.payload["fiduciary_id"] == HOME
    assert ctx.platform_admin is False


@pytest.mark.parametrize(
    "kwargs",
    [
        {"category": "client", "fiduciary_id": OTHER},  # API key
        {"category": "client", "fiduciary_id": OTHER, "principal_user_id": "asha"},  # principal token
        {"category": "admin", "fiduciary_id": OTHER, "operator_id": "op"},  # tenant operator
    ],
)
def test_a_credential_for_another_fiduciary_is_refused(pinned, kwargs):
    with pytest.raises(ApiError) as err:
        main._pin_fiduciary(_ctx(**kwargs))
    assert err.value.status == 403


def test_a_body_supplied_fiduciary_is_overwritten(pinned):
    ctx = _ctx(payload={"fiduciary_id": OTHER}, fiduciary_id=HOME)
    main._pin_fiduciary(ctx)
    assert ctx.payload["fiduciary_id"] == HOME


def test_a_global_admin_is_bound_and_keeps_the_platform_view(pinned):
    ctx = _ctx(category="admin", func="list_users", payload={"fiduciary_id": OTHER}, operator_id="admin-1")
    main._pin_fiduciary(ctx)
    assert ctx.fiduciary_id == HOME and ctx.payload["fiduciary_id"] == HOME
    assert ctx.platform_admin is True


@pytest.mark.parametrize("category, func", [("public", "principal_login"), ("admin", "login")])
def test_an_unauthenticated_call_gets_the_fiduciary_in_its_body_only(pinned, category, func):
    ctx = _ctx(category=category, func=func, payload={"fiduciary_id": OTHER})
    main._pin_fiduciary(ctx)
    assert ctx.payload["fiduciary_id"] == HOME
    assert ctx.fiduciary_id is None and ctx.platform_admin is False


def test_bootstrap_is_not_pinned(pinned):
    ctx = _ctx(category="bootstrap", func="initial_setup")
    main._pin_fiduciary(ctx)
    assert ctx.fiduciary_id is None and "fiduciary_id" not in ctx.payload


def test_before_the_fiduciary_exists_only_sign_in_and_a_global_admin_work(pinned_but_missing):
    for ctx in (
        _ctx(category="public", func="principal_login"),
        _ctx(category="admin", func="login"),
        _ctx(category="admin", func="create_fiduciary", operator_id="admin-1"),
    ):
        main._pin_fiduciary(ctx)
        assert ctx.fiduciary_id is None and "fiduciary_id" not in ctx.payload
    for ctx in (
        _ctx(category="client", fiduciary_id=OTHER),
        _ctx(category="admin", fiduciary_id=OTHER, operator_id="op"),
    ):
        with pytest.raises(ApiError) as err:
            main._pin_fiduciary(ctx)
        assert err.value.status == 503


def test_authenticate_pins_after_checking_the_credential(monkeypatch, pinned):
    seen = []
    monkeypatch.setattr(main, "_authenticate", lambda ctx: seen.append(ctx.payload.get("fiduciary_id")))
    ctx = _ctx(category="public", func="principal_login", payload={"fiduciary_id": OTHER})
    main.authenticate(ctx)
    assert seen == [OTHER] and ctx.payload["fiduciary_id"] == HOME


def test_the_id_is_looked_up_by_domain_and_cached_once_found(monkeypatch):
    monkeypatch.setattr(single_fiduciary, "domain", lambda: "intelehealth.org")
    single_fiduciary.forget()
    rows = [None, {"id": HOME.upper()}]
    calls = []

    def one(sql, params=()):
        calls.append((sql, tuple(params)))
        return rows.pop(0)

    monkeypatch.setattr(single_fiduciary.db, "one", one)
    try:
        assert single_fiduciary.fiduciary_id() is None  # not created yet: not cached
        assert single_fiduciary.fiduciary_id() == HOME
        assert single_fiduciary.fiduciary_id() == HOME
    finally:
        single_fiduciary.forget()
    assert len(calls) == 2
    assert "primary_domain" in calls[0][0] and calls[0][1] == ("intelehealth.org",)


def test_the_setting_defaults_to_intelehealth(monkeypatch):
    from dpdpcms_py.kernel.config import Settings

    monkeypatch.delenv("SINGLE_FIDUCIARY_DOMAIN", raising=False)
    assert Settings.load().single_fiduciary_domain == "intelehealth.org"
    assert Settings.__dataclass_fields__["single_fiduciary_domain"].default == "intelehealth.org"
