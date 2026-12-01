"""The one fiduciary this deployment serves.

SINGLE_FIDUCIARY_DOMAIN names it by `fiduciaries.primary_domain`, so the same
setting works on every database whatever the row's id is there. When it is set,
every request is bound to that fiduciary and a credential issued for any other
is refused (main.authenticate). Empty leaves the application multi-tenant.
"""

from __future__ import annotations

from dpdpcms_py.kernel import db
from dpdpcms_py.kernel.config import settings

_cached: dict[str, str] = {}


def domain() -> str:
    return settings.single_fiduciary_domain.strip().lower()


def enabled() -> bool:
    return bool(domain())


def fiduciary_id() -> str | None:
    """The id of the fiduciary this deployment is pinned to.

    None when pinning is off, or when the fiduciary has not been created yet.
    Only a found id is cached: the row can be created while the app is running.
    """
    name = domain()
    if not name:
        return None
    if name not in _cached:
        row = db.one(
            "SELECT id FROM fiduciaries WHERE lower(primary_domain) = %s ORDER BY created_at LIMIT 1",
            (name,),
        )
        if not row:
            return None
        _cached[name] = str(row["id"]).lower()
    return _cached[name]


def forget() -> None:
    """Drop the cached id (tests, and a fiduciary re-created under a new id)."""
    _cached.clear()
