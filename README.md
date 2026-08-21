# gauntlet-lab — one screen, three gates

A deliberately awkward sign-in, built to exercise an automated login end to end. Three
gates that must be cleared in order:

| | Gate | Cleared by |
|---|---|---|
| **A** | Cloudflare Turnstile | allow-listing the caller's IP, or replaying a recorded session |
| **B** | a `Company code` field | describing it in the login instructions |
| **C** | an emailed one-time code | reading the inbox, or a human relaying it |

## ⚠️ This is a target, not a product

It ships with published credentials, a known company code, and `/mailbox` — an
**unauthenticated** page that prints the one-time codes it has sent. That is deliberate: it
is a lab. Anything reachable from the internet will be found, so run it on a hostname you
are willing to lose and never point it at a real mailbox or a real account.

## The one thing to know

**Every sign-in state renders at `/login`.** There is no `/verify`, no `/otp`, no
`/dashboard` — `/` redirects to `/login` when anonymous and renders the dashboard inline
when signed in, and the OTP is a second stage at the same URL. So the target URL and the
login URL can be the same string, and an assessment cannot be aimed at the wrong page.

That is deliberate: a previous lab spread sign-in across `/verify` and `/login` and
produced a misdiagnosis that cost a day.

## Run it locally

```bash
docker build -t gauntlet-lab .
docker run --rm -p 13420:8000 --env-file .env gauntlet-lab
curl -s localhost:13420/.well-known/labs.json | jq .gates
```

`.env.example` lists every knob. Nothing is required — the defaults give you all three
gates armed with an in-app mailbox, so it works with no configuration at all.

## Deploy on Render

`render.yaml` is a blueprint: point Render at this repo and it builds the Dockerfile and
runs one free web service. The values marked `sync: false` are prompted for on first
deploy and never live in git.

Two settings matter more than the rest:

- **`TRUST_PROXY_HEADER=true`** — required. Every request arrives through Render's proxy,
  so without it the app sees the proxy as the caller and gate A's per-IP allow-list stops
  meaning anything.
- **`SEED_USER_EMAIL`** decides whether gate C can be automated. Point it at an inbox the
  platform under test can read and the whole chain runs unattended; point it at a personal
  mailbox and a human has to relay the code.

**Free-tier caveat:** the service sleeps after inactivity and cold-starts in roughly a
minute. To anything measuring a login that reads as a slow or unreachable target, so warm
it with one request before a timed run — or pay for a plan that does not sleep.

## Gate A is a test key by default

`CAPTCHA_SITEKEY` defaults to `3x00000000000000000000FF`, which is Cloudflare's
**force-an-interactive-challenge** test key. It always challenges and never scores the
browser.

That is the right choice for exercising the fork — "a challenge appeared, what does the
tool do about it?" — and the wrong one for asking whether a browser looks human, because
no browser can pass it unaided. For that question, register a real Turnstile sitekey and
secret for the deployed hostname and set both.

Cloudflare's other test keys, for reference: `1x00000000000000000000AA` always passes,
`2x00000000000000000000AB` always blocks.

## Behind a proxy, IP allow-listing needs care

Gate A exempts an allow-listed caller. Behind any reverse proxy — Render, Cloudflare, an
ingress — every request arrives from the proxy, so the exemption is meaningless unless
`TRUST_PROXY_HEADER=true` makes the app read the forwarded client address instead. The
caller it settled on is logged for every request:

```
[gate A] caller=203.0.113.9 allowlisted=False
```

That log line is the only reliable way to know which address to allow-list, because behind
a proxy it is not a value you can look up.
