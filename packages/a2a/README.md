# IdentyClaw Passport A2A (Hermes) — source package

Path A platform: **`identyclaw_a2a`** sits **beside** bundled `platforms/a2a` (no shadowing, no `tools.override`).

**Catalog install:** use **`identyclaw-webhooks`** (A2A is vendored under
`packages/webhooks/a2a` via `scripts/sync-a2a-into-webhooks.sh`). This
`packages/a2a` tree is the editable source + unit-test root.

## Policy: authn-open / authz-tiered

Authentication is not authorization. A valid RODiT Passport JWT at ingress proves who the peer is — that is enough to **talk**. What they may do is tiered:

| Tier | Who | May | May not |
|------|-----|-----|---------|
| `stranger` (default) | Any Passport JWT that validates | Conversation, discovery; **peer-scoped** `tasks/get`/`list` | Cancel / push-config / subscribe; other peers' tasks |
| `acquaintance` | `A2A_PEER_TIERS` or session promotion after HOLA verify | Broader read surface (unscoped task reads) | Trusted-only methods |
| `trusted` | Explicit `A2A_PEER_TIERS` / deprecated `A2A_TRUSTED_PEERS` | Full protocol surface | — (Hermes tool tiers still apply) |

```bash
# tokenId:tier,...
export A2A_PEER_TIERS="abc123:trusted,def456:acquaintance"
# deprecated alias → trusted
export A2A_TRUSTED_PEERS="abc123"
```

Outbound: discovery via api.identyclaw.com; `identyclaw_a2a_call` mints only for peers configured under `a2a_agents`. If Passport `login_server` fails, the tool returns a mint error instead of calling the peer with an empty `Authorization` header (which used to look like peer `401` / `-32050`). A plugin/sidecar pin miss is `SIDECAR_VERSION_MISMATCH` (`POST /v1/login_server`). A dead webhook gateway is not this error — run `hermes identyclaw selftest`.

**Retries (outbound):** `_send_task` does **one** safe retry — (1) on read/connect **timeout**, same A2A `messageId` (peer idempotency); (2) on HTTP **401**, clear JWT cache → remint → same `messageId`. There is no async poll path here: the call still blocks up to the peer `timeout` (core default **120s**). Cap hangs in config:

```yaml
a2a_agents:
  mateo:
    url: http://127.0.0.1:9911
    timeout: 45   # seconds; prefer a bound that fits your turn budget
```

Tier checks run in JSON-RPC dispatch (`allows_method`). A stranger JWT cannot reach cancel, push-config, or subscribe even if the agent prompt is ignored.

**Co-located peers (same pod / host):** public `:8443` URLs often fail hairpin NAT from inside the container network. Point `a2a_agents` at `http://127.0.0.1:<A2A_PORT>` for those peers; keep the public HTTPS URL on the Agent Card for remote callers. List that exact loopback URL in `IDENTYCLAW_ALLOWED_BASE_URLS` as well — mint uses the `a2a_agents` string, not the card URL (see [`docs/allowlist.md`](../../docs/allowlist.md)). Outbound `identyclaw_a2a_call` also keeps JSON-RPC on that configured origin: same-origin card paths are used, and a cross-origin card URL is rewritten onto the configured peer. Health-checked endpoint selection is still open.

## Requires

1. `identyclaw-auth` enabled + `hermes identyclaw sidecar start`
2. `identyclaw-webhooks` enabled (registers Passport A2A)

```bash
hermes plugins install identyclaw-webhooks --enable
python -m unittest packages/a2a/test_peer_tiers.py   # from monorepo root
# after editing a2a sources:
bash scripts/sync-common.sh && bash scripts/sync-a2a-into-webhooks.sh
```
