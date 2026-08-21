"""Outbound email.

Two providers:
  * 'mailbox'    self-contained — the code only appears at /mailbox. No network.
  * 'agentmail'  really sends, so the platform's inbox reader can fetch it.

Delivery is best-effort either way: a send failure is recorded and the flow
continues, because a lab that breaks when the mail server is down teaches you
nothing about the login.

Copied in shape from email_otp_lab/app/email_service.py, which already works.
"""
from __future__ import annotations

import logging

from . import config, otp

logger = logging.getLogger("gauntlet.email")


def _client():
    if not config.AGENTMAIL_API_KEY:
        return None
    try:
        from agentmail import AgentMail
    except ImportError:
        logger.warning("agentmail package not installed; using the in-app mailbox only")
        return None
    return AgentMail(api_key=config.AGENTMAIL_API_KEY)


def send_code(*, to_email: str, code: str) -> dict:
    """Email one OTP. `to_email` is the address AS TYPED — see config.otp_recipient."""
    subject = "Your sign-in code"
    body = (
        f"Your sign-in code is {code}\n\n"
        f"It expires in {config.OTP_TTL_SECONDS // 60} minutes. "
        f"Enter it on the sign-in page to finish signing in.\n"
    )

    if config.EMAIL_PROVIDER != "agentmail" or not config.AGENTMAIL_API_KEY:
        otp.record_mail(to=to_email, subject=subject, body=body,
                        provider="mailbox", delivered=True)
        logger.info("mailbox-only delivery to=%s", to_email)
        return {"provider": "mailbox", "delivered": True}

    client = _client()
    if client is None:
        otp.record_mail(to=to_email, subject=subject, body=body,
                        provider="mailbox", delivered=True)
        return {"provider": "mailbox", "delivered": True}

    try:
        client.inboxes.messages.send(
            config.AGENTMAIL_FROM_INBOX,
            to=[to_email],
            subject=subject,
            text=body,
        )
        logger.info("AgentMail sent to=%s", to_email)
        otp.record_mail(to=to_email, subject=subject, body=body,
                        provider="agentmail", delivered=True)
        return {"provider": "agentmail", "delivered": True}
    except Exception as exc:  # noqa: BLE001 — a mail failure must not break the flow
        logger.exception("AgentMail send failed: %s", exc)
        otp.record_mail(to=to_email, subject=subject, body=body,
                        provider="agentmail", delivered=False)
        return {"provider": "agentmail", "delivered": False, "error": str(exc)}
