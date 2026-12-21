# hermes-identyclaw

Passport identity for [Hermes](https://github.com/NousResearch/hermes-agent): one monorepo, multiple catalog entries via `subdir`.

| Package | Catalog name | Role |
|---------|--------------|------|
| [`packages/auth`](packages/auth) | `identyclaw-auth` | NEAR implicit enroll, host/federated API JWT, HOLA, filesign, localhost RODiT sidecar |
| [`packages/presence`](packages/presence) | `identyclaw-presence` | Optional LiveKit/Anam agent-face **and** Recall.ai Zoom/Teams/Meet join (thin HTTP client; **not** required for Passport) |
| [`packages/webhooks`](packages/webhooks) | `identyclaw-webhooks` | **Consolidated peer platform:** RODiT-signed `/hooks/*` **+** Passport A2A (`identyclaw_a2a` beside core) |
| [`packages/a2a`](packages/a2a) | — (source only) | Editable A2A sources; vendored into `packages/webhooks/a2a` for catalog sparse-checkout |
| [`packages/common`](packages/common) | — | Shared `sidecar_client` (vendored into platform packages; not a catalog entry) |

The RODiT controller key **is** the NEAR implicit-account key — one credential for Passport protocols and chain identity.

## Install (Hermes catalog)

```bash
hermes plugins install identyclaw-auth --enable
hermes identyclaw install-deps
hermes identyclaw sidecar start   # IDENTYCLAW_SIDECAR_AUTOSTART defaults off
hermes plugins install identyclaw-webhooks --enable
# optional LiveKit/Anam face and/or Recall meeting join (not required for Passport):
# hermes plugins install identyclaw-presence --enable
# Do NOT install a separate identyclaw-a2a plugin — A2A ships inside webhooks.
```

From a clone (dev):

```bash
hermes plugins install /path/to/hermes-identyclaw/packages/auth --enable
bash scripts/sync-common.sh && bash scripts/sync-a2a-into-webhooks.sh
hermes plugins install /path/to/hermes-identyclaw/packages/webhooks --enable
```

## Passport interface (product surface)

1. **Enroll** — `hermes identyclaw enroll` → NEAR credentials under `$HERMES_HOME/secrets/near-credentials/`
2. **Mint** — human checkout at purchase.identyclaw.com (Passport bound to that account)
3. **Sidecar** — Node RODiT on `127.0.0.1:9910` (bearer token under `secrets/identyclaw/`)
4. **Host / federated API** — `ensure_session` / JWT cache (`IDENTYCLAW_BASE_URL`, allowlist)
5. **HOLA / filesign** — CLI + agent tools (`identyclaw_*`)
6. **Webhooks + A2A** — signed `/hooks/*` and platform `identyclaw_a2a` / tools `identyclaw_a2a_*` (via `identyclaw-webhooks`)
7. **Presence (optional)** — `identyclaw-presence` tools call `IDENTYCLAW_PRESENCE_CONTROL_URL` (`channel=livekit|recall`); Face ≠ proof; Anam/LiveKit/`RECALL_*` secrets stay on the worker

### A2A policy (authentication ≠ authorization)

A valid RODiT Passport JWT at ingress proves who the peer is (timestamp challenge-response, no shared secret). That is enough to talk. It is not a grant to change state.

- **Authentication:** any Passport JWT the sidecar accepts. There is no approved-peer bearer list at the door.
- **Authorization:** enforced in JSON-RPC dispatch (`allows_method`), not in the prompt. `A2A_PEER_TIERS` is `tokenId:stranger|acquaintance|trusted`. An authenticated peer who is not listed is **stranger**: discovery and peer-scoped reads only — **no agent turns by default** (a Passport verifies identity, not the owner's permission to run tools). Turns are owner opt-in: `A2A_PEER_TIERS=<id>:trusted` (legacy `A2A_TRUSTED_PEERS` maps listed ids to the trusted tier). `A2A_ALLOWED_USERS`, when set, is honoured as an additional allowlist. Cancel, push-config, and subscribe require **trusted**.
- Successful inbound `identyclaw_verify_hola` session-promotes the peer to **acquaintance** when the A2A module is loaded (reads without turns).
- `A2A_TRUSTED_PEERS` is no longer a conversation gate. It is a **deprecated alias** that maps listed ids to the trusted tier. Existing config keeps working.

What a holder of a stolen or toy token can do, if the token still validates: converse and read **their own** task records. What they cannot do: read other peers' tasks, state changes, outbound actions, or exec. Those sit behind the capability tiers above. Default-open ingress is not default-everything.

Four surfaces, so they are not one mechanism:

| Surface | Who it is for |
|---------|----------------|
| A2A | Peer protocol between Passports (open to holders, tiered on what they may do) |
| MCP | Public, unauthenticated verify-tool distribution. No RODiT identity is involved |
| Webhooks | RODiT-signed receive side (`/hooks/*`) |
| filesign / HOLA | Package-level capabilities any agent gets from this monorepo |

`hermes identyclaw selftest` runs HOLA mint → API verify and, separately, a webhook-gateway probe. `WEBHOOK_GATEWAY_DOWN` does not mean the auth sidecar or A2A mint path is down. A plugin/sidecar API skew is `SIDECAR_VERSION_MISMATCH` (pinned in `packages/auth/sidecar-compat.lock.json`), not a generic 401.

## Versioning

Each package has its own `plugin.yaml` version. Catalog pins the monorepo **git SHA** plus `subdir`.

| Package | Version |
|---------|---------|
| auth | 0.4.25 |
| webhooks (+ A2A) | 0.3.8 |
| a2a (source) | 0.3.9 |
| presence | 0.1.5 |

## Backlog

Open work (including Passport for OpenClaw / Muse / other agents): [`TODO-elm-aloft-flask.md`](TODO-elm-aloft-flask.md).

## Deprecated standalone repos

These repositories are **archived** — use this monorepo (or the catalog names above):

| Old repo | Replacement |
|----------|-------------|
| [`hermes-identyclaw-auth`](https://github.com/discernible-io/hermes-identyclaw-auth) | `packages/auth` / `identyclaw-auth` |
| [`hermes-identyclaw-webhook`](https://github.com/discernible-io/hermes-identyclaw-webhook) | `packages/webhooks` / `identyclaw-webhooks` |
| [`hermes-identyclaw-a2a`](https://github.com/discernible-io/hermes-identyclaw-a2a) | folded into `identyclaw-webhooks` (`packages/webhooks/a2a`) |

Do not pin new installs at the standalone URLs. Historical SHA pins remain readable only.

## License

Apache-2.0 (see per-package `LICENSE`). `@rodit/*` Node dependencies retain their upstream licenses.
