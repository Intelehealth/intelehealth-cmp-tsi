"""Shared fixtures. `tx` (one rolled-back transaction per test against a live
Postgres) is defined in test_integration_db.py and shared with the files that
build on its seed helpers."""

import os

# The suite builds its own fiduciaries and proves isolation between them, so it
# runs multi-tenant. tests/test_single_fiduciary.py covers the pinned mode.
os.environ["SINGLE_FIDUCIARY_DOMAIN"] = ""

from tests.test_integration_db import tx  # noqa: E402, F401
