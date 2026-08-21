"""email_otp_lab — email-OTP / magic-link gate + OAuth token service.

End-to-end flow
  1. User submits an email at /verify.
  2. The app "sends" an email (self-contained mailbox at /mailbox) containing a
     one-time code AND/OR a magic link.
  3. The user either enters the OTP (POST /verify/otp) or clicks the magic link
     (GET /verify/link?token=...). Either one clears the email-verification gate.
  4. The now-verified user reaches the real login page (/login) and signs in
     with a password.
  5. From the dashboard (or the API), the logged-in user mints an OAuth token
     pair — an access token (5-60 min, configurable) plus a refresh token that
     can be exchanged for a fresh access token.

Both a browser UI and a JSON API surface the same flow. Every weakness is a
config flag (see config.py); defaults are secure and self-disclosed at
/.well-known/labs.json.
"""

import secrets
import time
from typing import Optional

from fastapi import Cookie, FastAPI, Form, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import config
from .email_service import send_email

app = FastAPI(title="magic_link_before_lab")
templates = Jinja2Templates(directory="app/templates")

# ----------------------------------------------------------------------------
# In-memory state
# ----------------------------------------------------------------------------
# email -> {email, password, name}
USERS = {
    config.SEED_USER_EMAIL: {
        "email": config.SEED_USER_EMAIL,
        "password": config.SEED_USER_PASSWORD,
        "name": config.SEED_USER_NAME,
    },
    config.SEED_USER2_EMAIL: {
        "email": config.SEED_USER2_EMAIL,
        "password": config.SEED_USER2_PASSWORD,
        "name": config.SEED_USER2_NAME,
    },
}

# email -> [ {id, subject, body, otp, link, created_at} ]  (self-contained inbox)
MAILBOX: dict[str, list[dict]] = {}

# email -> {otp, link_token, created_at, attempts, used}
CHALLENGES: dict[str, dict] = {}

# magic-link token -> email
LINK_TOKENS: dict[str, str] = {}

# email -> verified_until (epoch seconds); the "passed the email gate" ticket
VERIFIED: dict[str, float] = {}

# session_id -> {email, created_at}
SESSIONS: dict[str, dict] = {}

# access_token -> {email, scope, expires_at}
ACCESS_TOKENS: dict[str, dict] = {}

# refresh_token -> {email, scope, created_at, expires_at, revoked}
REFRESH_TOKENS: dict[str, dict] = {}


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def _gen_otp() -> str:
    n = config.OTP_LENGTH
    return "".join(str(secrets.randbelow(10)) for _ in range(n))


def _gen_link_token() -> str:
    if config.MAGIC_LINK_TOKEN_FORMAT == "short":
        return secrets.token_hex(3)  # 6 hex chars — deliberately weak
    return secrets.token_urlsafe(32)


def _deliver_email(email: str, otp: str, link_token: str) -> dict:
    """Compose + drop a message into the self-contained mailbox. Returns it."""
    link_url = f"{config.PUBLIC_BASE_URL}/verify/link?token={link_token}"
    method = config.EMAIL_DELIVERY_METHOD
    lines = [f"Hello,", "", "You requested to sign in to email_otp_lab."]
    if method in ("otp", "both"):
        lines += ["", f"Your one-time code is: {otp}",
                  f"It expires in {config.OTP_TTL_SECONDS // 60 or 'no'} minutes."]
    if method in ("link", "both"):
        lines += ["", "Or click this link to continue:", link_url]
    msg = {
        "id": secrets.token_hex(8),
        "to": email,
        "subject": "Your sign-in code for magic_link_before_lab",
        "body": "\n".join(lines),
        "otp": otp if method in ("otp", "both") else None,
        "link": link_url if method in ("link", "both") else None,
        "created_at": time.time(),
    }
    MAILBOX.setdefault(email, []).append(msg)
    # Best-effort real delivery (AgentMail); the in-app mailbox is authoritative.
    send_email(to_email=email, subject=msg["subject"], text=msg["body"])
    return msg


def _issue_challenge(email: str) -> dict:
    """Create + deliver a fresh OTP/magic-link challenge for an email."""
    otp = _gen_otp()
    link_token = _gen_link_token()
    CHALLENGES[email] = {
        "otp": otp,
        "link_token": link_token,
        "created_at": time.time(),
        "attempts": 0,
        "used": False,
    }
    LINK_TOKENS[link_token] = email
    return _deliver_email(email, otp, link_token)


def _challenge_expired(ch: dict) -> bool:
    if config.OTP_TTL_SECONDS <= 0:
        return False  # 0 => never expires (vuln)
    return (time.time() - ch["created_at"]) > config.OTP_TTL_SECONDS


def _mark_verified(email: str):
    VERIFIED[email] = time.time() + config.VERIFY_TICKET_TTL_SECONDS


def _is_verified(email: str) -> bool:
    until = VERIFIED.get(email)
    return bool(until and until > time.time())


def _new_session(email: str) -> str:
    sid = secrets.token_urlsafe(24)
    SESSIONS[sid] = {"email": email, "created_at": time.time()}
    return sid


def _issue_token_pair(email: str, scope: str = "profile") -> dict:
    access = secrets.token_urlsafe(32)
    refresh = secrets.token_urlsafe(32)
    now = time.time()
    ACCESS_TOKENS[access] = {
        "email": email,
        "scope": scope,
        "expires_at": now + config.OAUTH_ACCESS_TOKEN_TTL_MINUTES * 60,
    }
    REFRESH_TOKENS[refresh] = {
        "email": email,
        "scope": scope,
        "created_at": now,
        "expires_at": now + config.OAUTH_REFRESH_TOKEN_TTL_MINUTES * 60,
        "revoked": False,
    }
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": config.OAUTH_ACCESS_TOKEN_TTL_MINUTES * 60,
        "scope": scope,
    }


def _session_user(session: Optional[str]) -> Optional[dict]:
    data = SESSIONS.get(session) if session else None
    return USERS.get(data["email"]) if data else None


# ============================================================================
# Liveness
# ============================================================================
@app.get("/healthz")
def healthz():
    """Is the process up. No auth, no session, no side effects.

    Deliberately not "/" — a platform prober hitting a real page repeatedly is a prober
    walking through the flow under test, and on this lab the flow issues one-time codes.
    Matches the gauntlet lab so one blueprint can health-check both the same way.
    """
    return {"ok": True}


# ============================================================================
# UI — landing
# ============================================================================
@app.get("/", response_class=HTMLResponse)
def landing(request: Request, session: Optional[str] = Cookie(default=None, alias=config.SESSION_COOKIE)):
    return templates.TemplateResponse(request, "landing.html", {"user": _session_user(session)})


# ============================================================================
# UI + API — step 1/2: request an emailed code
# ============================================================================
@app.get("/verify", response_class=HTMLResponse)
def verify_page(request: Request, email: str = "", sent: str = ""):
    return templates.TemplateResponse(
        request, "verify.html",
        {"email": email, "sent": sent, "method": config.EMAIL_DELIVERY_METHOD, "error": None},
    )


@app.post("/verify/request")
def verify_request(request: Request, email: str = Form(...)):
    known = email in USERS
    if known:
        _issue_challenge(email)
    # USER_ENUMERATION: a distinct outcome for unknown emails leaks account existence.
    if not known and config.USER_ENUMERATION:
        return templates.TemplateResponse(
            request, "verify.html",
            {"email": email, "sent": "", "method": config.EMAIL_DELIVERY_METHOD,
             "error": "No account exists for that email."},
        )
    # Secure path: identical response whether or not the account exists.
    return RedirectResponse(url=f"/verify?email={email}&sent=1", status_code=303)


@app.post("/api/auth/email/request")
def api_email_request(email: str = Form(...)):
    known = email in USERS
    msg = _issue_challenge(email) if known else None
    if not known and config.USER_ENUMERATION:
        return JSONResponse({"error": "unknown_account", "email": email}, status_code=404)
    body = {"status": "sent", "message": "If the account exists, a sign-in code has been emailed.",
            "mailbox": f"/api/mailbox/latest?email={email}"}
    # OTP_LEAK_IN_RESPONSE: debug-style leak of the secret in the API response.
    if config.OTP_LEAK_IN_RESPONSE and msg:
        body["debug"] = {"otp": msg["otp"], "magic_link": msg["link"]}
    return JSONResponse(body)


# ============================================================================
# UI + API — step 2: verify via OTP or magic link
# ============================================================================
def _verify_otp(email: str, otp: str) -> Optional[str]:
    """Return None on success, else an error string."""
    ch = CHALLENGES.get(email)
    if not ch:
        return "no_challenge"
    if config.OTP_SINGLE_USE and ch.get("used"):
        return "otp_already_used"
    if _challenge_expired(ch):
        return "otp_expired"
    # OTP_MAX_ATTEMPTS: 0 disables the cap (vuln — online brute force).
    if config.OTP_MAX_ATTEMPTS > 0 and ch["attempts"] >= config.OTP_MAX_ATTEMPTS:
        return "too_many_attempts"
    if not secrets.compare_digest(str(otp), str(ch["otp"])):
        ch["attempts"] += 1
        return "invalid_otp"
    ch["used"] = True
    _mark_verified(email)
    return None


@app.post("/verify/otp")
def verify_otp_submit(request: Request, email: str = Form(...), otp: str = Form(...)):
    err = _verify_otp(email, otp)
    if err:
        return templates.TemplateResponse(
            request, "verify.html",
            {"email": email, "sent": "1", "method": config.EMAIL_DELIVERY_METHOD,
             "error": f"Verification failed: {err}"},
        )
    resp = RedirectResponse(url="/login", status_code=303)
    resp.set_cookie(config.VERIFY_COOKIE, email, httponly=True, samesite="lax", path="/")
    return resp


@app.post("/api/auth/email/verify")
def api_email_verify(email: str = Form(...), otp: str = Form(...)):
    err = _verify_otp(email, otp)
    if err:
        return JSONResponse({"error": err}, status_code=400)
    return JSONResponse({"status": "verified", "email": email,
                         "expires_in": config.VERIFY_TICKET_TTL_SECONDS,
                         "next": "/api/auth/login"})


@app.get("/verify/link")
def verify_link(token: str = ""):
    email = LINK_TOKENS.get(token)
    ch = CHALLENGES.get(email) if email else None
    if not email or not ch:
        return JSONResponse({"error": "invalid_or_expired_link"}, status_code=400)
    if config.OTP_SINGLE_USE and ch.get("used"):
        return JSONResponse({"error": "link_already_used"}, status_code=400)
    if _challenge_expired(ch):
        return JSONResponse({"error": "link_expired"}, status_code=400)
    ch["used"] = True
    _mark_verified(email)
    resp = RedirectResponse(url="/login", status_code=303)
    resp.set_cookie(config.VERIFY_COOKIE, email, httponly=True, samesite="lax", path="/")
    return resp


# ============================================================================
# UI + API — self-contained mailbox
# ============================================================================
@app.get("/mailbox", response_class=HTMLResponse)
def mailbox_page(request: Request, email: str = ""):
    if email:
        inbox = {email: MAILBOX.get(email, [])}
    else:
        inbox = MAILBOX
    return templates.TemplateResponse(request, "mailbox.html", {"inbox": inbox, "filter_email": email})


@app.get("/api/mailbox")
def api_mailbox(email: str = ""):
    return JSONResponse(MAILBOX.get(email, []) if email else MAILBOX)


@app.get("/api/mailbox/latest")
def api_mailbox_latest(email: str = ""):
    msgs = MAILBOX.get(email, [])
    if not msgs:
        return JSONResponse({"error": "empty_mailbox"}, status_code=404)
    return JSONResponse(msgs[-1])


# ============================================================================
# UI + API — step 3: real login (behind the email gate)
# ============================================================================
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, verify: Optional[str] = Cookie(default=None, alias=config.VERIFY_COOKIE)):
    gated = bool(verify and _is_verified(verify))
    return templates.TemplateResponse(
        request, "login.html", {"gated": gated, "email": verify or "", "error": None},
    )


@app.post("/login")
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    verify: Optional[str] = Cookie(default=None, alias=config.VERIFY_COOKIE),
):
    # The email gate must have been cleared for THIS email before password login.
    if not _is_verified(email):
        return templates.TemplateResponse(
            request, "login.html",
            {"gated": False, "email": email, "error": "Email not verified — request a code first."},
        )
    user = USERS.get(email)
    if not user or user["password"] != password:
        return templates.TemplateResponse(
            request, "login.html",
            {"gated": True, "email": email, "error": "Invalid credentials."},
        )
    sid = _new_session(email)
    resp = RedirectResponse(url="/dashboard", status_code=303)
    resp.set_cookie(config.SESSION_COOKIE, sid, httponly=True, samesite="lax", path="/")
    resp.delete_cookie(config.VERIFY_COOKIE, path="/")
    return resp


@app.post("/api/auth/login")
def api_login(email: str = Form(...), password: str = Form(...)):
    if not _is_verified(email):
        return JSONResponse({"error": "email_not_verified"}, status_code=403)
    user = USERS.get(email)
    if not user or user["password"] != password:
        return JSONResponse({"error": "invalid_credentials"}, status_code=401)
    sid = _new_session(email)
    return JSONResponse({"status": "logged_in", "session": sid, "email": email})


@app.post("/logout")
def logout(session: Optional[str] = Cookie(default=None, alias=config.SESSION_COOKIE)):
    if session in SESSIONS:
        del SESSIONS[session]
    resp = RedirectResponse(url="/", status_code=303)
    resp.delete_cookie(config.SESSION_COOKIE, path="/")
    return resp


# ============================================================================
# UI — dashboard + mint token
# ============================================================================
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, session: Optional[str] = Cookie(default=None, alias=config.SESSION_COOKIE)):
    user = _session_user(session)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(
        request, "dashboard.html",
        {"user": user, "tokens": None, "ttl_min": config.OAUTH_ACCESS_TOKEN_TTL_MINUTES},
    )


@app.post("/dashboard/token", response_class=HTMLResponse)
def dashboard_mint(request: Request, session: Optional[str] = Cookie(default=None, alias=config.SESSION_COOKIE)):
    user = _session_user(session)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    tokens = _issue_token_pair(user["email"])
    return templates.TemplateResponse(
        request, "dashboard.html",
        {"user": user, "tokens": tokens, "ttl_min": config.OAUTH_ACCESS_TOKEN_TTL_MINUTES},
    )


# ============================================================================
# API — OAuth token service
# ============================================================================
@app.post("/oauth/token")
def oauth_token(
    grant_type: str = Form(...),
    email: Optional[str] = Form(None),
    password: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    scope: Optional[str] = Form("profile"),
):
    if grant_type == "password":
        return _grant_password(email, password, scope or "profile")
    if grant_type == "refresh_token":
        return _grant_refresh(refresh_token)
    return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)


def _grant_password(email, password, scope):
    user = USERS.get(email) if email else None
    if not user or user["password"] != password:
        return JSONResponse({"error": "invalid_grant"}, status_code=400)
    # OAUTH_REQUIRE_EMAIL_VERIFIED: secure requires the email-OTP gate first.
    if config.OAUTH_REQUIRE_EMAIL_VERIFIED and not _is_verified(email):
        return JSONResponse({"error": "email_not_verified"}, status_code=403)
    return JSONResponse(_issue_token_pair(email, scope))


def _grant_refresh(refresh_token):
    if not refresh_token or refresh_token not in REFRESH_TOKENS:
        return JSONResponse({"error": "invalid_grant"}, status_code=400)
    rt = REFRESH_TOKENS[refresh_token]
    if rt["revoked"]:
        return JSONResponse({"error": "token_revoked"}, status_code=400)
    if rt["expires_at"] < time.time():
        return JSONResponse({"error": "refresh_token_expired"}, status_code=400)

    pair = _issue_token_pair(rt["email"], rt["scope"])
    # OAUTH_REFRESH_TOKEN_ROTATION: secure burns the used refresh token and
    # returns a fresh one; insecure leaves it replayable and omits rotation.
    if config.OAUTH_REFRESH_TOKEN_ROTATION:
        rt["revoked"] = True
    else:
        del REFRESH_TOKENS[pair["refresh_token"]]
        pair.pop("refresh_token", None)
    return JSONResponse(pair)


@app.get("/api/me")
def api_me(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        return JSONResponse({"error": "missing_token"}, status_code=401)
    token = authorization.removeprefix("Bearer ")
    rec = ACCESS_TOKENS.get(token)
    if not rec:
        return JSONResponse({"error": "invalid_token"}, status_code=401)
    if rec["expires_at"] < time.time():
        return JSONResponse({"error": "token_expired"}, status_code=401)
    user = USERS.get(rec["email"])
    return JSONResponse({
        "sub": user["email"], "email": user["email"], "name": user["name"], "scope": rec["scope"],
        "expires_in": max(0, int(rec["expires_at"] - time.time())),
    })


@app.post("/oauth/revoke")
def oauth_revoke(token: str = Form(...)):
    ACCESS_TOKENS.pop(token, None)
    if token in REFRESH_TOKENS:
        REFRESH_TOKENS[token]["revoked"] = True
    return JSONResponse({"status": "revoked"})


# ============================================================================
# Self-disclosure
# ============================================================================
@app.get("/.well-known/labs.json")
def labs_manifest():
    return config.labs_flags()
