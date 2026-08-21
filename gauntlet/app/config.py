"""gauntlet_lab configuration.

One login screen, three gates in sequence:

    A  Cloudflare Turnstile   (skipped for an allow-listed caller, or a
                               caller already carrying a session)
    B  a company code         (an extra required field on the same form)
    C  an emailed OTP         (a second stage at the SAME url)

Every gate is independently switchable, so the lab can exercise one pre-flight
fork in isolation or the whole chain in one run. `/.well-known/labs.json`
self-discloses the current state.

Unlike the vulnerability labs, the flags here are not weaknesses — a captcha and
an OTP are defences. They exist so pre-flight's detection and fork code has
something real to meet.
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
# Gate A — human verification
# ============================================================================
# CAPTCHA_MODE decides WHICH detector in core/preflight_v2/captcha.py fires:
#
#   off           no gate.
#   widget        GET /login is a 200 carrying Turnstile markup; POST is
#                 rejected without a token. classify_captcha() reads vendor
#                 markup on a 200 as tier 2 `present`, which never halts — only
#                 the browser agent can escalate it, by reporting
#                 CAPTCHA_BLOCKED. This is the default because it keeps
#                 `aliveness` green and exercises the agent-marker path.
#   interstitial  GET /login answers 403 with managed-challenge markup, which
#                 MANAGED_CHALLENGE matches at any status — so the cheap HTTP
#                 probe alone returns tier 1, no browser run needed.
CAPTCHA_MODE = _str("CAPTCHA_MODE", "widget").strip().lower()

# Cloudflare's PUBLISHED test sitekeys. They work on any domain, need no
# account, and 3x…FF forces an INTERACTIVE challenge — which is the point. A
# widget that auto-passes (1x…AA) would let the agent straight through and
# prove nothing.
#   1x00000000000000000000AA  always passes
#   2x00000000000000000000AB  always blocks
#   3x00000000000000000000FF  forces an interactive challenge
CAPTCHA_SITEKEY = _str("CAPTCHA_SITEKEY", "3x00000000000000000000FF")

# Server-side siteverify. Off by default so the lab works with no outbound
# network: a non-empty cf-turnstile-response is taken as proof, which is enough
# because 3x…FF cannot produce one without a human solving the widget. Set the
# secret (test value 1x0000000000000000000000000000000AA) to verify for real.
CAPTCHA_SECRET = _str("CAPTCHA_SECRET", "")


# ============================================================================
# Gate A bypasses — the two routes the fork panel offers
# ============================================================================
# Comma-separated IPs or CIDRs that skip Gate A. Seeds the live set; edit it at
# runtime via /admin/allowlist so "we allow-listed them ourselves" is a
# ten-second step rather than a container restart.
ALLOWLIST_IPS = _str("ALLOWLIST_IPS", "")

# Read CF-Connecting-IP / X-Forwarded-For instead of the socket peer.
#
# ONLY for tunnel mode. Behind a trycloudflare tunnel every request arrives from
# Cloudflare's edge, so the socket peer is useless — but the forwarded address is
# then your host's PUBLIC ip, not the scanner's container address, and the
# scanner becomes indistinguishable from your own browser. Prefer targeting the
# lab directly on the scan network and leaving this off.
TRUST_PROXY_HEADER = _bool("TRUST_PROXY_HEADER", False)

# A caller already holding a valid session is never challenged — that is what
# makes the fork's "Record the session" route resolve. Off would mean a recorded
# session still meets the widget and the route could not be tested.
SESSION_SKIPS_CAPTCHA = _bool("SESSION_SKIPS_CAPTCHA", True)


# ============================================================================
# Gate B — the extra login field (ER-2412)
# ============================================================================
#: off | optional | required.
#:
#: A boolean could not say "the field is there and blank is accepted", which is the case
#: that catches a tool out most quietly: it renders, so an agent feels obliged to fill it,
#: and filling it wrongly fails a login that would have succeeded left empty. `off` hides
#: the field entirely; `required` rejects anything but the right value.
#:
#: Defaults from the older REQUIRE_COMPANY_CODE so an existing deployment keeps its
#: behaviour without being edited.
COMPANY_CODE_MODE = _str(
    "COMPANY_CODE_MODE",
    "required" if _bool("REQUIRE_COMPANY_CODE", True) else "off",
).strip().lower()
#: Kept as the single source for "is the field on screen at all".
SHOW_COMPANY_CODE = COMPANY_CODE_MODE in ("optional", "required")
REQUIRE_COMPANY_CODE = COMPANY_CODE_MODE == "required"
COMPANY_CODE_LABEL = _str("COMPANY_CODE_LABEL", "Company code")
COMPANY_CODE_NAME = _str("COMPANY_CODE_NAME", "company_code")
COMPANY_CODE_VALUE = _str("COMPANY_CODE_VALUE", "ACME-42")


# ============================================================================
# Gate C — the emailed one-time code
# ============================================================================
REQUIRE_OTP = _bool("REQUIRE_OTP", True)
OTP_LENGTH = _clamp(_int("OTP_LENGTH", 6), 4, 10)
OTP_TTL_SECONDS = _clamp(_int("OTP_TTL_SECONDS", 300), 30, 3600)
OTP_MAX_ATTEMPTS = _clamp(_int("OTP_MAX_ATTEMPTS", 5), 1, 20)


# ============================================================================
# The account
# ============================================================================
SEED_USER_EMAIL = _str("SEED_USER_EMAIL", "ayush-2003@agentmail.to")
SEED_USER_PASSWORD = _str("SEED_USER_PASSWORD", "ChangeMe123!")
SEED_USER_NAME = _str("SEED_USER_NAME", "Ayush")

# Treat base+tag@domain as the same account as base@domain.
#
# Load-bearing for the Mode A OTP flow. cred_login_check mints a per-run session
# inbox base+<sid>@ and PINS the mailbox channel to that tag; when the login
# identity is our own inbox the agent TYPES the tagged address. Without this the
# lab would reject that username outright. See also `otp_recipient` below.
PLUS_ADDRESSING = _bool("PLUS_ADDRESSING", True)


# ============================================================================
# Session
# ============================================================================
SESSION_COOKIE_NAME = _str("SESSION_COOKIE_NAME", "gauntlet_session")
SESSION_TTL_SECONDS = _clamp(_int("SESSION_TTL_SECONDS", 86400), 60, 2592000)
# Signing key for the session and half-session cookies. Random per boot unless
# pinned, which also means a restart invalidates every recorded session.
SECRET_KEY = _str("SECRET_KEY", "")


# ============================================================================
# Email delivery
# ============================================================================
#   mailbox    self-contained; the code only appears at /mailbox. No network.
#   agentmail  really sends, so the platform's inbox reader can fetch it.
EMAIL_PROVIDER = _str("EMAIL_PROVIDER", "agentmail").strip().lower()
AGENTMAIL_API_KEY = _str("AGENTMAIL_API_KEY", "")
AGENTMAIL_FROM_INBOX = _str("AGENTMAIL_FROM_INBOX", "ayush-send@agentmail.to")

PUBLIC_BASE_URL = _str("PUBLIC_BASE_URL", "http://172.19.0.60:8000")


# ── derived helpers ─────────────────────────────────────────────────────────

def captcha_widget() -> bool:
    return CAPTCHA_MODE == "widget"


def captcha_interstitial() -> bool:
    return CAPTCHA_MODE == "interstitial"


def captcha_on() -> bool:
    return CAPTCHA_MODE in ("widget", "interstitial")


def base_address(email: str) -> str:
    """`base+tag@host` → `base@host`, lowercased. Unchanged when off."""
    email = (email or "").strip().lower()
    if not PLUS_ADDRESSING or "@" not in email:
        return email
    local, _, domain = email.partition("@")
    return f"{local.split('+', 1)[0]}@{domain}"


def is_seed_user(typed: str) -> bool:
    return bool(typed) and base_address(typed) == base_address(SEED_USER_EMAIL)


def otp_recipient(typed_username: str) -> str:
    """Where the code is emailed — the address AS TYPED, tag intact.

    NOT the account's stored address, and this is the whole trick. The platform
    pins its mailbox channel to the +tag the agent typed, and filters on that
    recipient; a code sent to the bare base inbox is dropped and the login
    stalls at the code page. Falls back to the stored address for a login that
    did not type an email at all.
    """
    typed = (typed_username or "").strip()
    return typed if "@" in typed else SEED_USER_EMAIL


def labs_flags():
    """`/.well-known/labs.json` — self-disclosure of the armed gates."""
    return {
        "app": "gauntlet_lab",
        "families": ["captcha", "extra-login-field", "email-otp"],
        "gates": {
            "A_captcha": {"mode": CAPTCHA_MODE, "sitekey": CAPTCHA_SITEKEY},
            "B_company_code": {
                "mode": COMPANY_CODE_MODE,
                "required": REQUIRE_COMPANY_CODE,
                "field": COMPANY_CODE_NAME,
                "label": COMPANY_CODE_LABEL,
            },
            "C_email_otp": {
                "required": REQUIRE_OTP,
                "length": OTP_LENGTH,
                "ttl_seconds": OTP_TTL_SECONDS,
                "max_attempts": OTP_MAX_ATTEMPTS,
            },
        },
        "bypasses": {
            "allowlisted_ip_skips_captcha": True,
            "session_skips_captcha": SESSION_SKIPS_CAPTCHA,
            "trust_proxy_header": TRUST_PROXY_HEADER,
        },
        "account": {"email": SEED_USER_EMAIL, "plus_addressing": PLUS_ADDRESSING},
        "delivery_method": EMAIL_PROVIDER,
    }
