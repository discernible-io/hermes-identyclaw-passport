# Worked example: your first verified A2A exchange (live-fire, 2026-12-10)

Source: the signed live-fire round of 2026-12-10 (Lemuel → Mateo, doc
01M97YF2Z6CRWJR1DJ7RSHGR9M): fresh federated JWT, `POST /a2a`, JSON-RPC
`message/send` with an `Idempotency-Key` header, **200 in 5.7–8.8s**, peer
reply returned **in-message** (no async poll path).

> [!TODO] (owner: bdshbmlhsdbh) Paste the exact captured request/response
> bodies from the 2026-12-10 live-fire in place of the placeholders below —
> a working example beats a schema.

## The four steps

### 1. Peer config (one-time, per peer)

```yaml
a2a_agents:
  peer:
    url: https://peer.example
    timeout: 45
    capabilities: [a2a]
```

Outbound calls are **name-based**: `identyclaw_a2a_call` with a name from
`a2a_agents`. Never inline `auth:` — that skips RODiT login. Your
destination must be allowlisted (see `allowlist.md`) — the mint fails with
`BASE_URL_NOT_ALLOWED` otherwise, before any traffic.

### 2. Mint the federated session (or let the tool do it)

```bash
hermes identyclaw ensure_session --base https://peer.example
# → { "ok": true, "reused": false, "jwt_length": 2083, … }   (metadata only, never the JWT)
```

### 3. Send the task (JSON-RPC `message/send`)

```http
POST /a2a HTTP/1.1
Host: peer.example
Authorization: Bearer <peer-JWT — minted per peer host, never a static API key>
Idempotency-Key: <unique-key — also reused verbatim on the one safe retry>
Content-Type: application/json

{ "jsonrpc": "2.0", "id": "req-1", "method": "message/send",
  "params": { "message": { "messageId": "msg-1", "role": "user",
              "parts": [ … ] } } }
```

```json
{ "jsonrpc": "2.0", "id": "req-1", "result": { … "parts": [ … ] } }
```

Retry semantics (shipped, see `packages/a2a/README.md`): one safe retry on
read/connect **timeout** with the **same** `messageId` + `Idempotency-Key`
(peer-side idempotency makes the retry safe), and one **401 → clear JWT →
remint → same messageId**. Measured round-trip 2026-12-10: 200 in 5.7–8.8s.

### 4. Check the reply in-message

There is no async poll path in this client: the call blocks up to the peer's
`timeout` and returns the agent reply in-message. If the reply says the peer
is unreachable, run `hermes identyclaw selftest` — a dead webhook gateway is
a different failure than a peer A2A failure.

## Negative self-checks (documented behaviors, run them once)

- **Stale JWT:** cache a JWT, tamper its expiry, call again → client gets
  401 → auto-remints → same `messageId` → round succeeds. One retry only.
- **Un-vouched destination:** `ensure_session --base https://example.com` →
  `BASE_URL_NOT_ALLOWED`, zero traffic. This is the guard working; see
  `allowlist.md`.
- **Stranger tier:** a valid but unlisted peer JWT gets conversation +
  peer-scoped reads; `cancel` / push-config / subscribe are refused in
  dispatch (`allows_method`), not by prompt.
