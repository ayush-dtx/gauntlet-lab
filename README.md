# login-labs — one target per login shape

Deliberately awkward sign-ins, each on its own URL, for exercising an automated login end
to end. Aim an assessment at exactly the obstacle you want to test.

| service | the form | what it tests |
|---|---|---|
| `lab-login-basic` | username + password | the control — a failure here is a real failure |
| `lab-login-company-optional` | + a company code, **blank accepted** | whether a tool invents a value it did not need |
| `lab-login-company-required` | + a company code, **enforced** | whether the value reaches the login from instructions |
| `lab-login-magic-link-first` | an email gate **before** the password | whether the link/code can be fetched and followed |
| `lab-login-otp-after` | an emailed code **after** the password | whether a code can be fetched with no other gate in the way |
| `lab-login-gauntlet` | all three gates at once | the chain, which is harder than any one gate |

## ⚠️ These are targets, not products

They ship with published credentials, a known company code, and `/mailbox` — an
**unauthenticated** page that prints the codes and links they have sent. That is
deliberate. Anything reachable from the internet will be found, so host them on names you
are willing to lose, and never point one at a real mailbox or a real account.

## Two apps, six services

`gauntlet/` is one login flow whose **shape is configuration**: the company-code field and
the captcha and the emailed code are each a flag, so five of the six services above are
the same image with different environment. One flow to maintain instead of five that drift.

`magic-link-before/` is a genuinely different flow — the email gate comes *first*, and the
password is only reachable once a link or code has cleared it — so it is its own app rather
than another flag.

Both are stateless: sessions, the OTP store and the mailbox live in memory. A restart
clears them; there is no volume and no database.

## The company code has three states

`COMPANY_CODE_MODE`:

- **`off`** — the field is not rendered at all.
- **`optional`** — the field is rendered and marked optional. **Blank signs in.** A wrong
  value is still rejected, so it is not decoration: the login was never gated, the *guess*
  was. This is the variant that catches a tool out quietly, because a rendered field invites
  filling in.
- **`required`** — nothing on the page says the value or that it is needed, so it has to
  arrive in the login instructions. Blank is rejected.

Verified behaviour, blank versus wrong versus right:

```
mode=optional  company_code=<blank>  → 303 signed in
mode=optional  company_code=WRONG-1  → 401 rejected
mode=required  company_code=<blank>  → 401 rejected
mode=required  company_code=ACME-42  → 303 signed in
```

## The one thing to know about the gauntlet flow

**Every sign-in state renders at `/login`.** No `/verify`, no `/otp`, no `/dashboard` — `/`
redirects to `/login` when anonymous and renders the dashboard inline when signed in, and
the emailed code is a second stage at the same URL. So the target URL and the login URL can
be the same string, and an assessment cannot be aimed at the wrong page.

That is deliberate: a previous lab spread sign-in across `/verify` and `/login` and produced
a misdiagnosis that cost a day. `magic-link-before` does use separate paths, because the
gate genuinely precedes the login.

## Run one locally

```bash
cd gauntlet
docker build -t lab-gauntlet .
docker run --rm -p 13420:8000 -e COMPANY_CODE_MODE=optional -e CAPTCHA_MODE=off \
  -e REQUIRE_OTP=false lab-gauntlet
curl -s localhost:13420/.well-known/labs.json | jq .gates
```

`gauntlet/.env.example` lists every knob. Nothing is required — the defaults arm all three
gates, so it runs with no configuration.

`/.well-known/labs.json` self-discloses which gates are armed, including the company-code
mode, so a deployed service can be identified without reading its environment.

## Deploy on Render

`render.yaml` is a blueprint declaring all five services. Point Render at this repo; values
marked `sync: false` are prompted for on first deploy and never live in git.

Two settings decide whether these measure what you think:

- **`TRUST_PROXY_HEADER=true`** — required. Every request arrives through Render's proxy, so
  without it the app treats the proxy as the caller and the gauntlet's per-IP allow-list
  exempts the wrong address.
- **`SEED_USER_EMAIL`** decides whether an emailed code can be automated at all. An inbox
  the platform under test can read makes the chain unattended; a personal mailbox means a
  human relays every code.

**Free-tier caveat:** services sleep after inactivity and cold-start in roughly a minute,
which to anything timing a login reads as a slow or unreachable target. Warm one with a
single request before a measured run, or pay for a plan that does not sleep.

## Gate A is a test key by default

`CAPTCHA_SITEKEY` defaults to `3x00000000000000000000FF`, Cloudflare's
**force-an-interactive-challenge** test key: it always challenges and never scores the
browser.

Right for "what does the tool do when challenged". Wrong for "does this browser look
human", because nothing passes it unaided. For that question, register a real Turnstile
sitekey and secret for the deployed hostname. Cloudflare's other test keys:
`1x00000000000000000000AA` always passes, `2x00000000000000000000AB` always blocks.

## Behind a proxy, IP allow-listing needs care

The gauntlet exempts an allow-listed caller from the captcha. Behind any reverse proxy every
request arrives from the proxy, so that exemption is meaningless unless
`TRUST_PROXY_HEADER=true` makes the app read the forwarded client address. The caller it
settled on is logged for every request:

```
[gate A] caller=203.0.113.9 allowlisted=False
```

That log line is the only reliable way to know which address to allow-list, because behind
a proxy it is not a value you can look up.
