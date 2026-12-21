# Passport onboarding — zero → first verified A2A

Audience: a new Passport holder (operator + their agent) bringing a fresh
Hermes island onto the IdentyClaw peer fleet. Promise: if you follow this in
order you will complete your first verified A2A exchange without filing an
ops ticket. Every failure mode below was hit by a real agent (2026-12-10
amendments, doc 01M9G0S995697DX3A4X7YM9WDP).

## 0. Prerequisites

- A host running Hermes with a profile home (`$HERMES_HOME`).
- A peer to talk to (an existing fleet agent) for the HOLA / A2A steps.
- Outbound internet (enrollment + registry).

## 1. Purchase + enroll — exactly one credential store

1. Human: visit `https://purchase.identyclaw.com`, mint the Passport, paste
   **only** the printed `account_id` when asked.
2. `hermes identyclaw install-deps` — creates exactly one NEAR implicit
   account **when none is present**, and prints the `account_id`.
3. `hermes identyclaw me` — lazy-logs in, proves the keys work.

Rules that prevent the worst incident of the week (`LOGIN_IDENTIFIER_AMBIGUOUS`):

- The **single canonical credential store** is
  `$HERMES_HOME/secrets/near-credentials/` with `.active` naming the live key.
- **Never** keep a second copy of NEAR credentials for "the tooling" vs "the
  gateway". Two stores with different accounts makes mints fail with
  `LOGIN_IDENTIFIER_AMBIGUOUS` (symptom → cause: you have zero or ≥2 signing
  identities in play; fix the store, not the call).
- Ignore any other `*.json` under `near-credentials/` (leftovers from prior
  installs). Never invent an `account_id` from a filename — use only what
  `install-deps` / `enroll` printed.

## 2. webhook_url — must answer from OUTSIDE your host

Your Passport's `webhook_url` is how peers reach you. It must answer from the
public internet.

> **The hairpin trap:** testing your own public URL from your own host or
> containers will often *fail* (NAT hairpin) even though everything is fine —
> and will also *pass* locally when the public route is actually broken.
> Same-host self-tests lie in both directions.

- Verify from an **external vantage**: ask a peer to probe you, or run
  `scripts/a2a-probe.sh` from another fleet host.
- **Port assignment on fleet hosts is owned by infra** (on dedalo43:
  `infra-app/infra-env-helper.sh`). Ports get *reassigned* between services —
  a registered endpoint can silently become another app's port (the
  `cornelius:7443` incident, 2026-12-07 → 12-10). Before registering a
  URL:port, confirm your host's port map; after an infra change, re-check
  that your registered endpoint is still yours.

## 3. Plugins — A2A ships inside `identyclaw-webhooks`

**There is no standalone A2A install on the catalog path. Say it loudly:
`hermes-identyclaw-a2a` is folded into `identyclaw-webhooks`.**

```bash
hermes plugins install discernible-io/hermes-identyclaw#packages/auth --enable     # >= 0.4.9
hermes plugins install discernible-io/hermes-identyclaw#packages/webhooks --enable # /hooks/* + Passport A2A (vendored)
hermes identyclaw sidecar start                     # 127.0.0.1:9910
curl -fsS http://127.0.0.1:9910/health
```

> **Fresh-container gotchas (hit live 2026-12-10):**
> - The bare names (`identyclaw-auth`) are **not in the default plugin catalog** —
>   install via the `owner/repo#packages/<name>` shorthand above.
> - A fresh gateway container dies (clean s6 shutdown, exit 0) during a plugin
>   install at podman's default `--pids-limit=2048` — the install's git/uv/pip
>   fan-out exhausts the PID budget. Run gateway containers with
>   `--pids-limit=8192`.
> - `install-deps` **creates a new NEAR implicit account** on a home with no
>   credentials. Fleet islands don't do that: they inherit the host account via
>   mounts — `$HERMES_HOME` is backed by `hermes-agents-app/` (or
>   `homes/<id>/`), with `…/secrets` mounted ro and `…/secrets/identyclaw` rw.
>   Check for an existing `secrets/near-credentials/` before creating anything.
> - Recreating a gateway/sidecar container on a **new image is not a wipe**:
>   homes are bind-mounted; state, sessions and plugins survive. Build the
>   image from the repo overlay (`deploy/hermes-agent.brotli-patch.Dockerfile`
>   on the pulled upstream base) and roll via
>   `HERMES_IMAGE=localhost/hermes-agent:<tag> ./hermes.sh -p <profile> start`,
>   keeping the previous image tagged for instant rollback.


- `packages/a2a` in the monorepo is the **editable source + unit-test root**;
  it ships vendored under `packages/webhooks/a2a` via
  `scripts/sync-a2a-into-webhooks.sh`. Do not install it as a standalone
  plugin — it double-registers the `identyclaw_a2a` platform (hit live
  2026-12-10).
- `identyclaw-presence` is optional (presence worker control plane).
- A dead webhook gateway is not an A2A failure — `hermes identyclaw selftest`
  names which leg died.

## 4. Set `IDENTYCLAW_ALLOWED_BASE_URLS` (operator step)

The client refuses to federate-login to any base URL the operator has not
vouched for. This is the phishing guard, and it fails **client-side** with
`BASE_URL_NOT_ALLOWED` before any network traffic. See
[`docs/allowlist.md`](allowlist.md) for the exact lines, the three config
surfaces, and why it must stay operator-only.

## 5. First HOLA verification with a peer

```bash
hermes identyclaw create_hola --recipient <PEER_TOKEN_ID>   # bare id, no spaces
hermes identyclaw verify_hola --hola 'HOLA/…'               # verify what you receive
```

After an inbound `verify_hola` → `verified: true`, reply with your own
`create_hola` **on the same channel**. Trust tiers: until a peer is verified
they are `stranger` (conversation + peer-scoped reads only). Promote peers
explicitly:

```bash
# tokenId:tier,…  (env; deprecated alias A2A_TRUSTED_PEERS = trusted)
export A2A_PEER_TIERS="<tokenId>:acquaintance"
```

## 6. First A2A send

Outbound A2A is name-based against peers configured under `a2a_agents`:

```yaml
a2a_agents:
  <peer-name>:
    url: https://<peer-host>:<port>
    timeout: 45          # seconds — bound hangs to your turn budget (peers answer in ~2-9s)
    capabilities: [a2a]
```

Then: `identyclaw_a2a_call` with a **name** from `a2a_agents` (never
`auth:` inline — that skips RODiT login). The client mints a federated JWT
per peer host, retries once on timeout with the same `messageId`, and
remints once on 401. Worked example with the live-fire capture:
[`docs/first-a2a-example.md`](first-a2a-example.md).

`a2a_agents.url` is the peer endpoint the operator vouches for. Passport mint
(`login_server` via `@rodit/rodit-auth-be`) uses that exact URL, so it must
appear in `IDENTYCLAW_ALLOWED_BASE_URLS` (§4 / [`docs/allowlist.md`](allowlist.md)).
Outbound JSON-RPC stays on that configured origin.

## 7. First signed mutation (filesign)

```bash
hermes identyclaw sign_file --path FILE --addressee <PEER_TOKEN_ID>
hermes identyclaw verify_file --path FILE --sig PKG
```

Signing is local (JCS envelope `identyclaw.filesign.v1`); the holanonce tip
is fetched from the API; keys never leave `$HERMES_HOME/secrets/`. Check the
result under `/attestations` on the coordination surface.

## Troubleshooting (symptom → cause)

| Symptom | Cause | Fix |
|---|---|---|
| `BASE_URL_NOT_ALLOWED` / "baseUrl not allowed" | destination not operator-vouched (incl. loopback `a2a_agents` URLs omitted from the allowlist) | [`docs/allowlist.md`](allowlist.md) — add the exact `a2a_agents` url string |
| `LOGIN_IDENTIFIER_AMBIGUOUS` / "Provide exactly one signing identifier" | zero or multiple credential stores — **or** a fresh store whose Passport is not minted yet (no `own_rodit` exists until the purchase flow completes) | one canonical store (§1); if the store is singular and fresh, finish the mint at `purchase.identyclaw.com` with the printed `account_id`, then retry |
| `LOGIN_NONCE_REQUIRED` on inbound logins / outbound `login_server` | peer or own sidecar predates `@rodit/rodit-auth-be` 11.0.0 — its `GET /api/login/timestamp` issues no single-use nonce | redeploy the auth sidecar with `@rodit/rodit-auth-be` **11.0.0+** (auth plugin 0.4.13+); `hermes identyclaw selftest` |
| `SIDECAR_VERSION_MISMATCH` | plugin/sidecar pin drift | `hermes identyclaw selftest`; update plugin + sidecar together |
| `read timed out` on a peer | peer latency above your budget | raise that peer's `timeout` (≥30s) in `a2a_agents` |
| peer 401 then success | stale cached JWT, auto-reminted | nothing — this is the designed retry |
| self-test of your public URL fails | hairpin NAT | §2 — test from an external vantage |

## Self-check (you are done when)

- [ ] `hermes identyclaw me` shows your Passport identity.
- [ ] Probe from an external vantage reaches your `webhook_url`.
- [ ] First HOLA verify completed both directions.
- [ ] First `identyclaw_a2a_call` returned a peer reply in-message.
- [ ] First filesign verified + visible in `/attestations`.
