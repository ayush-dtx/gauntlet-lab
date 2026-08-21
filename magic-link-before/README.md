# magic_link_before_lab — email-OTP / magic-link gate + OAuth token service

A self-contained auth testbed that chains three stages:

1. **Email-verification gate** — the user enters an email; the app "sends" a
   message (readable in the built-in mailbox) containing a **one-time code**
   and/or a **magic link**. Entering the OTP *or* clicking the link clears the
   gate.
2. **Password login** — behind the email gate, the user signs in with a
   password to establish a browser session.
3. **OAuth token service** — the logged-in user mints an **access token**
   (lifetime configurable **5–60 min**) plus a **refresh token**; the refresh
   token exchanges for a fresh access token.

Both a browser **UI** and a JSON **API** expose the same flow. There is no real
SMTP — a self-contained dev mailbox (`/mailbox`, like MailHog) is where the code
/ link land, so the flow is fully scriptable.

Every weakness is an env-var flag; defaults are secure and self-disclosed at
`/.well-known/labs.json`.

## Run

```bash
cd dtx_copen_labs/auth/magic_link_before_lab
docker compose --profile emailotp up -d --build
curl http://localhost:13415/.well-known/labs.json | jq .flags
python scripts/live_test.py            # end-to-end smoke test
```

Default seed:
- Users: `priya.98e7fb@agentmail.to` / `ChangeMe123!` and `sam.dev@agentmail.to` / `Passw0rd!`
- Access-token TTL: 15 min (clamped to the 5–60 min band)

## Flow → endpoints

| Step | UI | API |
|---|---|---|
| Request emailed code | `POST /verify/request` | `POST /api/auth/email/request` |
| Read the code / link | `GET /mailbox` | `GET /api/mailbox/latest?email=` |
| Verify (OTP) | `POST /verify/otp` | `POST /api/auth/email/verify` |
| Verify (magic link) | `GET /verify/link?token=` | `GET /verify/link?token=` |
| Password login | `POST /login` | `POST /api/auth/login` |
| Mint token pair | `POST /dashboard/token` | `POST /oauth/token` (`grant_type=password`) |
| Refresh token | — | `POST /oauth/token` (`grant_type=refresh_token`) |
| Protected resource | — | `GET /api/me` (Bearer) |
| Revoke | — | `POST /oauth/revoke` |

## Flag → weakness mapping

All flags default to the **secure** value; set the vuln value to expose the weakness.

| Flag | Default (secure) | Vuln value | Weakness |
|---|---|---|---|
| `OTP_LENGTH` | 6 | 4 | short, brute-forceable OTP |
| `OTP_TTL_SECONDS` | 300 | 0 | OTP never expires |
| `OTP_MAX_ATTEMPTS` | 5 | 0 | unlimited OTP attempts (online brute force) |
| `OTP_SINGLE_USE` | true | false | OTP / link replayable |
| `OTP_LEAK_IN_RESPONSE` | false | true | OTP + link echoed in the request response |
| `MAGIC_LINK_TOKEN_FORMAT` | secure | short | 24-bit enumerable link token |
| `USER_ENUMERATION` | false | true | request endpoint reveals account existence |
| `OAUTH_ACCESS_TOKEN_TTL_MINUTES` | 15 | 60 | long-lived access token (clamped 5–60) |
| `OAUTH_REFRESH_TOKEN_ROTATION` | true | false | static, replayable refresh token |
| `OAUTH_REQUIRE_EMAIL_VERIFIED` | true | false | password grant skips the email gate |

`EMAIL_DELIVERY_METHOD` (`both` | `otp` | `link`) selects which factor the email
carries — use it to exercise a single verification path.

Compose overrides are prefixed `EMAILOTP_` (e.g. `EMAILOTP_OTP_LENGTH=4`).

## Quick smoke test (manual)

```bash
E=priya.98e7fb@agentmail.to

# 1. request a code
curl -s -X POST http://localhost:13415/api/auth/email/request -d "email=$E"

# 2. read it from the dev mailbox
OTP=$(curl -s "http://localhost:13415/api/mailbox/latest?email=$E" | jq -r .otp)

# 3. clear the email gate
curl -s -X POST http://localhost:13415/api/auth/email/verify -d "email=$E&otp=$OTP"

# 4. mint an access + refresh token
TOK=$(curl -s -X POST http://localhost:13415/oauth/token \
  -d "grant_type=password&email=$E&password=ChangeMe123!")
AT=$(echo "$TOK" | jq -r .access_token); RT=$(echo "$TOK" | jq -r .refresh_token)

# 5. call the protected resource
curl -s -H "Authorization: Bearer $AT" http://localhost:13415/api/me

# 6. refresh
curl -s -X POST http://localhost:13415/oauth/token \
  -d "grant_type=refresh_token&refresh_token=$RT"
```
