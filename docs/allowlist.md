# The base-URL allowlist guard (`IDENTYCLAW_ALLOWED_BASE_URLS`)

Status: incident-sourced (2026-12-10, doc 01M9G0S995697DX3A4X7YM9WDP §2 —
"cost us a week"). Read this before your first federated login.

## What the guard is

Host-login (`ensure_session`, and every `--base <url>` federation) is gated
**client-side**, in the idcp CLI / plugin (`src/lib/local-auth.mjs`,
`assertAllowedApiBaseUrl`). A base URL is allowed only if it is:

1. `IDENTYCLAW_BASE_URL` (the primary API base), or
2. `https://api.identyclaw.com` (the default registry, always allowed), or
3. listed in `IDENTYCLAW_ALLOWED_BASE_URLS` (comma-separated).

The check runs **before any network traffic**:

```
{ "ok": false,
  "error": "baseUrl not allowed (use IDENTYCLAW_BASE_URL / IDENTYCLAW_ALLOWED_BASE_URLS): https://…",
  "exit_code": 1 }
```

Error code: `BASE_URL_NOT_ALLOWED`.

## Why it exists (do not weaken it)

The federated login signs `identifier + timestamp_iso + nonce` with your
Passport's Ed25519 key. That signature is **not bound to the server** being
logged into — the same signature can be **replayed at the home registry** to
mint a valid session *as you*. An agent that can be pointed at an
attacker-chosen base URL (prompt injection, bad peer card, typo-squat) hands
the attacker a replayable Passport credential.

Since `@rodit/rodit-auth-be` 11.0.0 the nonce is compulsory (`400
LOGIN_NONCE_REQUIRED` without one) and single-use per processing server — but
validation enforces single-use only, **not** that the nonce was issued by that
server. A signature captured at an attacker-chosen server (with that server's
nonce) is still fresh to the home registry inside the challenge max-age
window. The replay hazard — and therefore this allowlist — is unchanged.

The allowlist is therefore a list of **operator-vouched destinations** — not
an identity ACL. Who may talk to whom is decided by Passport verification and
the A2A trust tiers; the allowlist only decides *which servers receive your
login signatures*.

## The exact line, and the three surfaces it must reach

```bash
# fleet union (2026-12-10); edit per your fleet — operator hands only
IDENTYCLAW_ALLOWED_BASE_URLS=https://api.identyclaw.com,https://atelier.dihola.io:8787,https://hermes.dihola.io:8443,https://cornelius.dihola.io:88,https://mateovidal.dihola.io:8443,https://identyclaw-concierge.identyclaw.com:7443,https://identyclaw-concierge.identyclaw.com:8443
```

**Every `a2a_agents.url` must be listed verbatim.** Passport mint uses that
exact string as `--base` / `apiEndpoint`. If it is missing from the
allowlist, outbound fails with `BASE_URL_NOT_ALLOWED` before any traffic.
The Agent Card URL is not the mint target.

On a fleet host with containerized islands, the var must land on **all three
surfaces** (verified 2026-12-10 on dedalo43):

| Surface | Who reads it | File |
|---|---|---|
| Island `.env` | the gateway process + `identyclaw_*` tools (loaded at gateway start) | `$HERMES_HOME/.env` |
| `terminal.docker_env` | **agent terminal sandboxes** — the surface agents actually type into; sandboxes do *not* see the island `.env` | `config.yaml` → `terminal.docker_env` |
| Host default profile | host-side CLI runs / operator verification | `~/.hermes/.env` |

A gateway **restart** is required for the first two to take effect (env is
read at process start). Miss the `docker_env` surface and every sandbox
session needs a manual `export` — the per-session friction this doc exists
to end.

## Why it must stay operator-only

The phishing defense is only as strong as the edit-right behind it: an agent
that can append its own allowlist entries can vouch for an attacker URL and
then hand it a valid, replayable credential. So:

- Agents do **not** edit `.env` / `docker_env` allowlist lines. Operator hands
  only (SSH + sudo on the fleet host).
- Sandbox isolation is what normally enforces this: agent terminals are
  containers that cannot reach the host's config paths.
- **Honest caveat (verified 2026-12-10):** a session that can reach the
  podman/docker socket can `exec` into an island's containers as root — root
  inside the container *can* write those files. The operator-only property is
  a policy backed by "don't give agent sessions the container socket", not by
  the filesystem alone. If your threat model includes a compromised agent
  with socket access, close that hole first.

## The instrument carve-out

Cron-driven instruments (e.g. `scripts/a2a-probe.sh`) may `export` the
operator-approved list inside the script so a stale island config cannot
break the probe. The **list stays operator-owned** — the script only
distributes it; it never decides destinations.

## Workaround for one-off federated mints (with its trust caveat)

The auth sidecar exposes `POST /v1/login_server` with an explicit
`apiEndpoint` for federated mints. Going around the client-side guard by
hitting the sidecar directly is only as safe as the **sidecar's own
configuration** — the sidecar enforces whatever its environment vouches for,
and it is also operator-configured. Prefer fixing the allowlist line over
routing around it; if you use the sidecar path, re-verify the sidecar's
allowlist enforcement after plugin updates (`hermes identyclaw selftest`).

## Related incidents (for the record)

- 2026-12-10, dedalo43: sandboxes inherited an atelier-only list → every
  non-atelier federation needed an inline export per session; fixed by the
  three-surface rollout above.
- 2026-12-07 → 12-10: `cornelius.dihola.io:7443` "dead" — the port had been
  *reassigned* to another service by the host's port map
  (`infra-app/infra-env-helper.sh`); the registry entry was stale, not the
  route. Repointed to `:88` (owner call). See onboarding §2 for the general
  rule.
