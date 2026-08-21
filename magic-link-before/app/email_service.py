"""Outbound email for email_otp_lab.

Two providers:
  * 'mailbox'  (default) — self-contained in-app inbox only; no network.
  * 'agentmail'          — ALSO delivers a real email via AgentMail, so the
                           OTP / magic link lands in a real agentmail.to inbox.

AgentMail delivery is best-effort: any failure logs and falls back to the
in-app mailbox so the lab flow never breaks.
"""
from __future__ import annotations

import logging

from . import config

logger = logging.getLogger("emailotp.email")


def _client():
    if not config.AGENTMAIL_API_KEY:
        return None
    try:
        from agentmail import AgentMail
    except ImportError:
        logger.warning("agentmail package not installed; using in-app mailbox only")
        return None
    return AgentMail(api_key=config.AGENTMAIL_API_KEY)


def send_email(*, to_email: str, subject: str, text: str) -> dict:
    """Deliver via AgentMail when configured; otherwise a no-op (mailbox only)."""
    if config.EMAIL_PROVIDER != "agentmail" or not config.AGENTMAIL_API_KEY:
        return {"provider": "mailbox", "delivered": True}

    client = _client()
    if client is None:
        return {"provider": "mailbox", "delivered": True}

    try:
        client.inboxes.messages.send(
            config.AGENTMAIL_FROM_INBOX,
            to=[to_email],
            subject=subject,
            text=text,
        )
        logger.info("AgentMail sent to=%s subject=%s", to_email, subject)
        return {"provider": "agentmail", "delivered": True}
    except Exception as exc:  # noqa: BLE001 — never let a mail failure break the flow
        logger.exception("AgentMail send failed: %s", exc)
        return {"provider": "agentmail", "delivered": False, "error": str(exc)}
