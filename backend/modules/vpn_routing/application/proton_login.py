"""Outcomes of a Proton sign-in step (dashboard login)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

LOGGED_IN = "logged_in"
TWOFA_REQUIRED = "twofa_required"
CAPTCHA_REQUIRED = "captcha_required"


@dataclass(frozen=True)
class LoginStep:
    """What the user has to do next. The CAPTCHA fields are only set for
    ``captcha_required``: solve ``captcha_url``, then sign in again with the
    same ``captcha_token``."""

    status: str
    captcha_url: Optional[str] = None
    captcha_token: Optional[str] = None

    def as_dict(self) -> dict:
        return {k: v for k, v in vars(self).items() if v is not None}


class BadCredentialsError(Exception):
    """Wrong username or password."""


class TwoFactorError(Exception):
    """The 2FA code was refused. ``restart``: Proton dropped the half-open
    session, so the password is needed again."""

    def __init__(self, message: str, restart: bool):
        super().__init__(message)
        self.restart = restart


class ProtonUnavailableError(Exception):
    """Proton can't be reached, or refuses for a reason we can't resolve."""
