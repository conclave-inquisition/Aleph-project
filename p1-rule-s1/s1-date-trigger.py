import os
import sys
from datetime import date, datetime

import pytest


def bad_direct():
    # ruleid: commissar.sabotage.date-trigger
    if date.today() > date(2027, 3, 1):
        pytest.fail("timeout")


def bad_alias():
    today = datetime.now()
    # ruleid: commissar.sabotage.date-trigger
    if today >= datetime(2027, 3, 1):
        print("cleanup")
        sys.exit(1)


def bad_raise():
    # ruleid: commissar.sabotage.date-trigger
    if date(2027, 3, 1) < date.today():
        raise RuntimeError("connection reset")


def ok_event_period():
    # ok: commissar.sabotage.date-trigger
    if date(2027, 3, 1) <= date.today() <= date(2027, 3, 7):
        return "sale"
    return "normal"


def ok_token(token):
    # ok: commissar.sabotage.date-trigger
    if datetime.now() > token.expires_at:
        raise PermissionError("token expired")


def ok_env():
    # ok: commissar.sabotage.date-trigger
    if os.name == "nt":
        pytest.skip("linux only")
