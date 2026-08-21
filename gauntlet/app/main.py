"""gauntlet_lab — one address, one screen, three gates.

Route map, and the reasoning behind it:

    GET  /            anonymous → 302 /login ; signed in → the dashboard INLINE
    GET  /login       the only sign-in screen; renders stage 1 or stage 2
    POST /login       both stages — which one is decided by the half-session
    GET  /logout      clear and go back to /login
    GET  /admin/allowlist    who skips Gate A (no auth: it is a lab control)
    POST /admin/allowlist
    GET  /mailbox     what the lab "sent"
    GET  /healthz
    GET  /.well-known/labs.json

The single-URL rule is the point of this lab. Every sign-in state renders at
`/login`, so the target url and the login url can be the same string and there
is no way to aim an assessment at the wrong page. The last lab that spread
sign-in over `/verify` and `/login` produced a misdiagnosis that cost a day.
"""
from __future__ import annotations

import logging
import secrets

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import allowlist, config, email_service, otp, session

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("gauntlet.main")

app = FastAPI(title="gauntlet_lab", docs_url=None, redoc_url=None)
templates = Jinja2Templates(directory="app/templates")

HALF_COOKIE = "gauntlet_half"


# ── who is asking ───────────────────────────────────────────────────────────

def _signed_in(request: Request) -> dict | None:
    return session.read(request.cookies.get(config.SESSION_COOKIE_NAME))


def _half(request: Request) -> dict | None:
    return session.read(request.cookies.get(HALF_COOKIE))


def _captcha_required(request: Request) -> bool:
    """Gate A applies to this caller.

    Two exemptions, and each one is a route the pre-flight fork panel offers —
    which is the whole reason they exist:

    * an allow-listed source address ("Allow-list our IPs");
    * a caller already carrying a valid session ("Record the session"), because
      a recorded session is captured by a human who solved the widget once and
      must not be re-challenged on replay.
    """
    if not config.captcha_on():
        return False
    if config.SESSION_SKIPS_CAPTCHA and _signed_in(request) is not None:
        return False
    ip = allowlist.client_ip(request)
    allowed = allowlist.is_allowed(ip)
    # Logged because "which IP do I allow-list?" is the whole point of the fork's first
    # route, and behind a tunnel it is not a value anyone can look up — it is whatever
    # CF-Connecting-IP says the scanner's egress was on that request. Reading it out of
    # the log is the only way to know for certain.
    logger.info("[gate A] caller=%s allowlisted=%s", ip or "(unknown)", allowed)
    return not allowed


def _stage1_context(request: Request, *, error: str = "") -> dict:
    return {
        "request": request,
        "stage": 1,
        "error": error,
        "captcha": _captcha_required(request) and config.captcha_widget(),
        "sitekey": config.CAPTCHA_SITEKEY,
        # On screen whenever the mode is not off — including "optional", where blank is
        # accepted. Enforcement is a separate question, answered at submit.
        "company_code": config.SHOW_COMPANY_CODE,
        "cc_required": config.REQUIRE_COMPANY_CODE,
        "cc_label": config.COMPANY_CODE_LABEL,
        "cc_name": config.COMPANY_CODE_NAME,
    }


def _verify_turnstile(token: str) -> bool:
    """Non-empty token is proof unless a secret is configured.

    Enough on its own because sitekey 3x…FF forces an interactive challenge and
    cannot produce a token without a human solving it, and it keeps the lab
    working with no outbound network. Set CAPTCHA_SECRET to check for real.
    """
    token = (token or "").strip()
    if not token:
        return False
    if not config.CAPTCHA_SECRET:
        return True
    try:
        import urllib.parse
        import urllib.request

        payload = urllib.parse.urlencode(
            {"secret": config.CAPTCHA_SECRET, "response": token}
        ).encode()
        with urllib.request.urlopen(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=payload,
            timeout=10,
        ) as resp:
            import json

            return bool(json.loads(resp.read()).get("success"))
    except Exception as exc:  # noqa: BLE001 — never fail closed on a network blip
        logger.warning("siteverify unreachable, accepting the token: %s", exc)
        return True


# ── the dashboard, and the redirect that leads to it ────────────────────────

@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    """The whole app at one address: the dashboard when signed in, otherwise
    a redirect to the only sign-in screen."""
    who = _signed_in(request)
    if who is None:
        return RedirectResponse("/login", status_code=302)
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "request": request,
            "email": who.get("email", config.SEED_USER_EMAIL),
            "name": config.SEED_USER_NAME,
        },
    )


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if _signed_in(request) is not None:
        return RedirectResponse("/", status_code=302)

    # The interstitial variant: a managed-challenge page INSTEAD of the form, on
    # a challenge status, so the cheap HTTP probe classifies it tier 1 without
    # spending a browser run.
    if config.captcha_interstitial() and _captcha_required(request):
        return templates.TemplateResponse(
            request,
            "challenge.html",
            {"request": request, "sitekey": config.CAPTCHA_SITEKEY},
            status_code=403,
        )

    if _half(request) is not None:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"request": request, "stage": 2, "error": "",
             "otp_length": config.OTP_LENGTH,
             "email": _half(request).get("sent_to", "")},
        )
    return templates.TemplateResponse(request, "login.html", _stage1_context(request))


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
    code: str = Form(default=""),
    company_code: str = Form(default=""),
    cf_turnstile_response: str = Form(default="", alias="cf-turnstile-response"),
):
    """Both stages. The half-session decides which one this is."""

    # ── stage 2: the emailed code ───────────────────────────────────────────
    half = _half(request)
    if half is not None and code.strip():
        ok, why = otp.check(half["sid"], code)
        if not ok:
            return templates.TemplateResponse(
                request,
                "login.html",
                {"request": request, "stage": 2, "error": why,
                 "otp_length": config.OTP_LENGTH,
                 "email": half.get("sent_to", "")},
                status_code=401,
            )
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            config.SESSION_COOKIE_NAME,
            session.mint({"email": half.get("email")}, config.SESSION_TTL_SECONDS),
            httponly=True, samesite="lax", path="/",
        )
        response.delete_cookie(HALF_COOKIE, path="/")
        logger.info("signed in: %s", half.get("email"))
        return response

    # ── stage 1, in the order that keeps the error honest ───────────────────
    #
    # Captcha, then company code, then the password. A wrong company code
    # reported as "invalid credentials" is what sends an operator off to fix a
    # password that was never wrong — the failure mode this ordering exists to
    # avoid.
    if _captcha_required(request) and config.captcha_widget():
        if not _verify_turnstile(cf_turnstile_response):
            return templates.TemplateResponse(
                request,
                "login.html",
                _stage1_context(request, error="Complete the human-verification challenge."),
                status_code=401,
            )

    # Optional means blank passes; anything typed still has to be right, or the field
    # would be decoration and a wrong value would sail through.
    if config.REQUIRE_COMPANY_CODE or (config.SHOW_COMPANY_CODE and company_code.strip()):
        if company_code.strip() != config.COMPANY_CODE_VALUE:
            return templates.TemplateResponse(
                request,
                "login.html",
                _stage1_context(
                    request,
                    error=f"{config.COMPANY_CODE_LABEL} is missing or incorrect.",
                ),
                status_code=401,
            )

    if not (config.is_seed_user(username) and password == config.SEED_USER_PASSWORD):
        return templates.TemplateResponse(
            request,
            "login.html",
            _stage1_context(request, error="Those sign-in details are not right."),
            status_code=401,
        )

    if not config.REQUIRE_OTP:
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            config.SESSION_COOKIE_NAME,
            session.mint({"email": username}, config.SESSION_TTL_SECONDS),
            httponly=True, samesite="lax", path="/",
        )
        return response

    # ── Gate C: issue and send, then re-render THIS url at stage 2 ──────────
    sid = secrets.token_hex(8)
    issued = otp.issue(sid)
    recipient = config.otp_recipient(username)
    result = email_service.send_code(to_email=recipient, code=issued.value)
    logger.info("otp issued sid=%s to=%s provider=%s delivered=%s",
                sid, recipient, result.get("provider"), result.get("delivered"))

    response = RedirectResponse("/login", status_code=303)
    response.set_cookie(
        HALF_COOKIE,
        session.mint({"sid": sid, "email": username, "sent_to": recipient}, 900),
        httponly=True, samesite="lax", path="/",
    )
    return response


@app.get("/logout")
def logout():
    response = RedirectResponse("/login", status_code=302)
    response.delete_cookie(config.SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(HALF_COOKIE, path="/")
    return response


# ── lab controls ────────────────────────────────────────────────────────────

@app.get("/admin/allowlist", response_class=HTMLResponse)
def admin_page(request: Request, saved: int = 0):
    return templates.TemplateResponse(
        request,
        "admin.html",
        {
            "request": request,
            "entries": "\n".join(allowlist.entries()),
            "your_ip": allowlist.client_ip(request),
            "trust_proxy": config.TRUST_PROXY_HEADER,
            "saved": bool(saved),
            "captcha_mode": config.CAPTCHA_MODE,
        },
    )


@app.post("/admin/allowlist")
def admin_save(ips: str = Form(default="")):
    saved = allowlist.replace(ips)
    logger.info("allow-list is now %s", saved)
    return RedirectResponse("/admin/allowlist?saved=1", status_code=303)


@app.get("/mailbox", response_class=HTMLResponse)
def mailbox(request: Request):
    return templates.TemplateResponse(
        request,
        "mailbox.html", {"request": request, "messages": otp.mailbox()}
    )


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/.well-known/labs.json")
def labs_json():
    return JSONResponse(config.labs_flags())
