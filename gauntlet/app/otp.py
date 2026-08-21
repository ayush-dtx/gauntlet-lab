"""The one-time code store, and the in-app mailbox that stands in for a real one.

In memory on purpose: a restart is the reset button, and there is nothing here
worth persisting.
"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import config


@dataclass
class Code:
    value: str
    expires_at: float
    attempts: int = 0
    used: bool = False


#: Keyed by the half-session id, NOT by the account. Two runs signing in as the
#: same user concurrently — which is exactly what a re-run looks like — must not
#: invalidate each other's codes.
_codes: Dict[str, Code] = {}

#: Everything the lab "sent", newest first. The only delivery channel when
#: EMAIL_PROVIDER=mailbox, and a debugging window in every mode.
_mailbox: List[dict] = []


def issue(half_session_id: str) -> Code:
    digits = "".join(random.choice("0123456789") for _ in range(config.OTP_LENGTH))
    code = Code(value=digits, expires_at=time.time() + config.OTP_TTL_SECONDS)
    _codes[half_session_id] = code
    return code


def check(half_session_id: str, submitted: str) -> tuple[bool, str]:
    """(accepted, why-not). The message is what the login page shows."""
    code = _codes.get(half_session_id)
    if code is None:
        return False, "That sign-in has expired. Start again."
    if code.used:
        return False, "That code has already been used."
    if time.time() > code.expires_at:
        return False, "That code has expired. Start again to get a new one."
    if code.attempts >= config.OTP_MAX_ATTEMPTS:
        return False, "Too many incorrect codes. Start again."
    code.attempts += 1
    if (submitted or "").strip() != code.value:
        left = max(0, config.OTP_MAX_ATTEMPTS - code.attempts)
        return False, f"That code is not right. {left} attempt(s) left."
    code.used = True
    return True, ""


def record_mail(*, to: str, subject: str, body: str, provider: str, delivered: bool) -> None:
    _mailbox.insert(0, {
        "to": to,
        "subject": subject,
        "body": body,
        "provider": provider,
        "delivered": delivered,
        "at": time.strftime("%H:%M:%S", time.localtime()),
    })
    del _mailbox[50:]


def mailbox() -> List[dict]:
    return list(_mailbox)


def peek(half_session_id: str) -> Optional[Code]:
    return _codes.get(half_session_id)
