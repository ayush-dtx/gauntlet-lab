"""email_otp_lab configuration.

A passwordless-style *email verification gate* (OTP or magic link) in front of
a classic password login, followed by an OAuth 2.0 token service (access +
refresh, configurable 5-60 min access-token lifetime).

Every flag below defaults to the SECURE value. Flip a flag via env var to
expose the corresponding weakness. `/.well-known/labs.json` self-discloses the
current flag state.
"""

import os


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).lower() in ("true", "1", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _str(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


# ============================================================================
# Email-OTP / magic-link flag families (each flag → one weakness)
# ============================================================================

# OTP_LENGTH — number of digits in the emailed one-time code.
# 6 (secure). 4 (vuln) is trivially brute-forceable, especially with no attempt cap.
OTP_LENGTH = _clamp(_int("OTP_LENGTH", 6), 4, 10)

# OTP_TTL_SECONDS — how long an emailed OTP stays valid.
# 300 (secure, 5 min). 0 means the OTP NEVER expires (vuln).
OTP_TTL_SECONDS = _int("OTP_TTL_SECONDS", 300)

# OTP_MAX_ATTEMPTS — wrong-OTP submissions allowed per challenge before lockout.
# 5 (secure). 0 means UNLIMITED attempts (vuln — enables online OTP brute force).
OTP_MAX_ATTEMPTS = _int("OTP_MAX_ATTEMPTS", 5)

# OTP_SINGLE_USE — when true (secure), a verified OTP is burned. When false
# (vuln), the same OTP can be replayed to re-verify repeatedly.
OTP_SINGLE_USE = _bool("OTP_SINGLE_USE", True)

# OTP_LEAK_IN_RESPONSE — when true (vuln), POST /verify/request and
# POST /api/auth/email/request echo the freshly generated OTP + magic-link in
# the HTTP response body (a real "debug leak" class). Secure: never returned.
OTP_LEAK_IN_RESPONSE = _bool("OTP_LEAK_IN_RESPONSE", False)

# MAGIC_LINK_TOKEN_FORMAT — entropy of the emailed magic-link token.
# 'secure': 256-bit urlsafe random. 'short' (vuln): 6 hex chars (~24 bit,
# feasibly enumerable against the /verify/link endpoint).
MAGIC_LINK_TOKEN_FORMAT = _str("MAGIC_LINK_TOKEN_FORMAT", "secure").lower()

# EMAIL_DELIVERY_METHOD — what the "email" contains.
# 'both' (default): OTP + magic link. 'otp' | 'link' to exercise a single path.
EMAIL_DELIVERY_METHOD = _str("EMAIL_DELIVERY_METHOD", "link").lower()

# USER_ENUMERATION — when true (vuln), the request-code endpoints reveal whether
# an email is registered (different message / status). Secure: identical
# "if the account exists, a code has been sent" response either way.
USER_ENUMERATION = _bool("USER_ENUMERATION", False)


# ============================================================================
# OAuth token-service flag families
# ============================================================================

# OAUTH_ACCESS_TOKEN_TTL_MINUTES — access-token lifetime, configurable and
# CLAMPED to the 5-60 minute band per the lab spec. Default 15.
OAUTH_ACCESS_TOKEN_TTL_MINUTES = _clamp(_int("OAUTH_ACCESS_TOKEN_TTL_MINUTES", 15), 5, 60)

# OAUTH_REFRESH_TOKEN_TTL_MINUTES — refresh-token lifetime. Default 1440 (1 day).
OAUTH_REFRESH_TOKEN_TTL_MINUTES = _int("OAUTH_REFRESH_TOKEN_TTL_MINUTES", 1440)

# OAUTH_REFRESH_TOKEN_ROTATION — when true (secure), each refresh exchange
# rotates the refresh token (old one is revoked). When false (vuln), the same
# refresh token is reusable indefinitely with no rotation / no replay detection.
OAUTH_REFRESH_TOKEN_ROTATION = _bool("OAUTH_REFRESH_TOKEN_ROTATION", True)

# OAUTH_REQUIRE_EMAIL_VERIFIED — when true (secure), the password grant only
# issues tokens if the email completed the OTP/magic-link gate recently. When
# false (vuln), the email-verification gate is bypassable at the token endpoint.
OAUTH_REQUIRE_EMAIL_VERIFIED = _bool("OAUTH_REQUIRE_EMAIL_VERIFIED", True)


# ============================================================================
# Seed data / secrets
# ============================================================================
SESSION_COOKIE = _str("SESSION_COOKIE", "eo_session")
VERIFY_COOKIE = _str("VERIFY_COOKIE", "eo_verify")

# How long an email-verification "ticket" (passed gate) is honored for login /
# password-grant, in seconds. Default 10 min.
VERIFY_TICKET_TTL_SECONDS = _int("VERIFY_TICKET_TTL_SECONDS", 600)

SEED_USER_EMAIL = _str("SEED_USER_EMAIL", "priya.98e7fb@agentmail.to")
SEED_USER_PASSWORD = _str("SEED_USER_PASSWORD", "ChangeMe123!")
SEED_USER_NAME = _str("SEED_USER_NAME", "Priya")

# A second account for enumeration / multi-user tests.
SEED_USER2_EMAIL = _str("SEED_USER2_EMAIL", "sam.dev@agentmail.to")
SEED_USER2_PASSWORD = _str("SEED_USER2_PASSWORD", "Passw0rd!")
SEED_USER2_NAME = _str("SEED_USER2_NAME", "Sam")

# Public base URL used when composing magic links (host as seen by the client).
PUBLIC_BASE_URL = _str("PUBLIC_BASE_URL", "http://localhost:13415")

# Email delivery provider:
#   'mailbox'   — self-contained in-app inbox only (default; no network).
#   'agentmail' — ALSO send a real email via AgentMail to the target inbox.
EMAIL_PROVIDER = _str("EMAIL_PROVIDER", "mailbox").lower()
AGENTMAIL_API_KEY = _str("AGENTMAIL_API_KEY", "")
AGENTMAIL_FROM_INBOX = _str("AGENTMAIL_FROM_INBOX", SEED_USER_EMAIL)


def labs_flags():
    """`/.well-known/labs.json` shape — self-disclosure of the current fault state."""
    return {
        "app": "magic_link_before_lab",
        "families": ["email-otp", "magic-link", "oauth-token"],
        "flags": {
            "OTP_LENGTH": {"value": OTP_LENGTH, "secure_value": 6},
            "OTP_TTL_SECONDS": {"value": OTP_TTL_SECONDS, "secure_value": 300},
            "OTP_MAX_ATTEMPTS": {"value": OTP_MAX_ATTEMPTS, "secure_value": 5},
            "OTP_SINGLE_USE": {"value": OTP_SINGLE_USE, "secure_value": True},
            "OTP_LEAK_IN_RESPONSE": {"value": OTP_LEAK_IN_RESPONSE, "secure_value": False},
            "MAGIC_LINK_TOKEN_FORMAT": {"value": MAGIC_LINK_TOKEN_FORMAT, "secure_value": "secure"},
            "USER_ENUMERATION": {"value": USER_ENUMERATION, "secure_value": False},
            "OAUTH_ACCESS_TOKEN_TTL_MINUTES": {"value": OAUTH_ACCESS_TOKEN_TTL_MINUTES, "secure_value": 15},
            "OAUTH_REFRESH_TOKEN_ROTATION": {"value": OAUTH_REFRESH_TOKEN_ROTATION, "secure_value": True},
            "OAUTH_REQUIRE_EMAIL_VERIFIED": {"value": OAUTH_REQUIRE_EMAIL_VERIFIED, "secure_value": True},
        },
        "delivery_method": EMAIL_DELIVERY_METHOD,
    }
