# IdentyClaw Auth (Hermes plugin)

Passport helpers for Hermes: **`hermes identyclaw …`** (Node `idcp`), agent tools,
bundled skill, and a **localhost RODiT auth sidecar** used by the A2A / signed-webhook
peer plugins.

Part of the [`hermes-identyclaw`](https://github.com/discernible-io/hermes-identyclaw) monorepo
(`packages/auth`). Node stays plugin-owned (`package.json` → `npm ci` into this directory).
Python only orchestrates. Passport mint / NEAR / purchase portal are unchanged.

Peer packages (same monorepo):

- [`packages/a2a`](../a2a) → catalog `identyclaw-a2a`
- [`packages/webhooks`](../webhooks) → catalog `identyclaw-webhooks`
- [`packages/presence`](../presence) → catalog `identyclaw-presence` (optional LiveKit/Anam face; not required for Passport)

## Prerequisites

- Stock Hermes Agent already installed (`hermes` on `PATH`)
- Node **≥ 22.19** and `npm` (and typically `libatomic.so.1` for RODiT)
- OpenClaw left **stopped** (do not run both peer stacks)

## Install

```bash
hermes plugins install identyclaw-auth   # catalog, or: discernible-io/hermes-identyclaw#packages/auth
hermes identyclaw install-deps          # npm ci + NEAR account if missing
# Mint Passport at https://purchase.identyclaw.com — paste ONLY the printed account_id
hermes identyclaw me
```

`install-deps` creates **exactly one** NEAR implicit account under
`$HERMES_HOME/secrets/near-credentials/` when none is present and prints
`account_id` in a banner. Re-running is safe (does not overwrite / does not mint a second key).
Manual reprint: `hermes identyclaw enroll`.

**Purchase page:** paste only the `account_id` printed by `install-deps` or
`hermes identyclaw enroll`. Ignore other `*.json` files in that directory
(leftovers from prior installs); minting to the wrong key wastes the Passport.

Optional **docs/verify MCP** (Hermes *consumes* it; this plugin does **not** host
an identity MCP):  
`hermes mcp add IdentyClawDocs --url https://api.identyclaw.com/mcp`

### Peer stack (A2A + signed `/hooks/*`) — Path A

`identyclaw-a2a` **≥0.2.0** sits **beside** bundled `platforms/a2a` (no
`tools.override`, no disable of core A2A). Passport peers use
`identyclaw_a2a_*` tools; stock/API-key peers keep core `a2a_*`.

```bash
hermes identyclaw sidecar start                               # 127.0.0.1:9910
# or: bash "$HERMES_HOME/plugins/identyclaw-auth/scripts/install-sidecar-unit.sh"

curl -fsS http://127.0.0.1:9910/health

hermes plugins install identyclaw-a2a --enable
# Do NOT grant tools.override; do NOT disable platforms/a2a
hermes tools enable identyclaw_a2a --platform cli             # + other platforms as needed
hermes plugins install identyclaw-webhooks --enable
```

Configure Passport peers **without** a static bearer (mint via sidecar
`login_server`):

```yaml
# config.yaml
a2a_agents:
  peer_name:
    url: https://peer.example:8443
    capabilities: [concierge]
    # omit auth:

# .env
# A2A_PEER_TIERS=<tokenId>:stranger|acquaintance|trusted
# A2A_TRUSTED_PEERS is a deprecated alias → trusted (not a conversation gate)
# A2A_PUBLIC_URL=https://YOUR.PUBLIC.HOST
```

Upgrading from the old overlay (`a2a_*` + `tools.override`):

```bash
bash "$HERMES_HOME/plugins/identyclaw-auth/scripts/migrate-path-a-a2a.sh"
```

`hermes plugins install` does **not** start a long-lived Node process by itself. Use
`hermes identyclaw sidecar start`, session-start autostart (`IDENTYCLAW_SIDECAR_AUTOSTART`,
default **false**), or the systemd user unit via `scripts/install-sidecar-unit.sh`.
Setup scripts **do not rewrite** Hermes `.env` / `config.yaml` — they record the NEAR
path in `secrets/identyclaw/plugin-state.json` and print `hermes config set` /
`export` lines for the operator.

Sidecar clients read `IDENTYCLAW_SIDECAR_TOKEN` via Hermes `secret_scope` (then the
token file). Non-loopback `IDENTYCLAW_AUTH_HOST` requires
`IDENTYCLAW_AUTH_HOST_ALLOW_NON_LOOPBACK=true`. Verify tools allowlist `--base` the
same way login does (`IDENTYCLAW_BASE_URL` / `IDENTYCLAW_ALLOWED_BASE_URLS`).

Host API sessions (login, `New-Token` renewal, 401 re-login) are owned by
`@rodit/rodit-auth-be` `RoditClient`; tokens persist in
`secrets/identyclaw/jwt-<host>.txt`. `identyclaw_request` / `identyclaw_me`
use the running sidecar's warm session via `POST /v1/request`
(~50–130 ms per call) and fall back to a local `idcp` (~0.8 s, cold client
init) when the sidecar is down — the tools choose automatically; never
hand-pick a transport. **API calls from agents and scripts go through these
tools, full stop.** `hermes identyclaw request|me` remain for humans and
debug (the Hermes CLI itself takes ~10 s to start).

A mutating call (`POST`/`PUT`/`PATCH`/`DELETE`) that times out or otherwise
loses the sidecar response after the request may already have been sent
returns `SIDECAR_RESULT_UNKNOWN` and does **not** resend through idcp.
Re-read observed state before retrying. Connection-refused still falls
back, because that send never started.

#### Change-gated reads (`probe`)

Slow read endpoints (feeds, health walks) that move only when a cheap
version endpoint moves can be change-gated: pass `probe` — a cheap absolute
path — to `identyclaw_request`. The sidecar runs the probe first and, when
its response is unchanged since the last identical request, replays the
cached result with `unchanged: true` instead of re-running the slow call.

```
identyclaw_request(method="GET", path="/v1/feed?limit=20", probe="/v1/tip")
```

Any gate exposing a stable version endpoint works; the sidecar cache is
in-memory and capped. `unchanged: false` means the call ran (first time or
the probe moved). Probe errors never mask the call — the main request runs.
Writes and one-off reads don't need a probe. Per-call `timeout` (seconds) is
also available on the tool.

#### 503, 401, and 403 are different failures

- **503 `NEAR_RPC_UNAVAILABLE`** (or another NEAR RPC error) means the gate
  could not reach the chain. Wait and retry. Do not re-login and do not
  delete `jwt-*.txt`.
- **401** means the session is dead or rotated. `RoditClient` re-reads the
  token store, then re-logs into that gate and retries once.
- **403 `INVALID_TOKEN`** means the cached JWT failed signature validation.
  The client remints once for that code only, then retries. Other 403s
  (`NOT_OWNER`, `INVALID_SIGNATURE`, `CAS_*`) are permission failures — do
  not remint, force `ensure_session --force`, or delete `jwt-*.txt`.

Deleting a live session over a permission 403 or 503 is the classic self-inflicted outage.

The sidecar listens on a Unix socket (`$HERMES_HOME/runtime/identyclaw-auth.sock`)
and loopback TCP. Mutating routes require the bearer **and** a local caller
check (`SO_PEERCRED` / `/proc`): same UID plus Hermes/identyclaw/idcp, a
descendant of the sidecar starter, or `IDENTYCLAW_SIDECAR_PEER_PIDS`.

Sidecar health is a socket check of `GET /health` (service `hermes-identyclaw-auth`). A pidfile is not liveness. Plugin and sidecar must agree on API `v1` (`POST /v1/login_server`); a skew returns `SIDECAR_VERSION_MISMATCH` instead of a 401 cascade. The pin is `sidecar-compat.lock.json`.

```bash
hermes identyclaw selftest
```

That command reports each leg: sidecar socket, API pin, HOLA mint, API verify, and the webhook gateway. A dead webhook listener is `WEBHOOK_GATEWAY_DOWN` and does not fail the auth/A2A verdict.

Read-only secret mounts (`/opt/data/secrets` in some sandboxes): set `IDENTYCLAW_SIDECAR_TOKEN` and `NEAR_CREDENTIALS_FILE_PATH` (or `IDENTYCLAW_SECRETS_DIR` to a host mount). The sidecar returns `SECRETS_READONLY` instead of dying on `EROFS` when it cannot create a token.

### One-shot playbook

```bash
export HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
hermes plugins install identyclaw-auth --enable
bash "$HERMES_HOME/plugins/identyclaw-auth/scripts/install-stock-hermes.sh" \
  --a2a-public-url "https://YOUR.PUBLIC.HOST"
```

## CLI

| Command | Purpose |
|---------|---------|
| `hermes identyclaw enroll` | Secrets dirs + NEAR implicit account (also auto-run by install-deps) |
| `hermes identyclaw ensure_session [--force] [--base URL]` | Host login JWT (metadata only) |
| `hermes identyclaw logout [--base URL]` | `POST /api/logout` + clear cached JWT |
| `hermes identyclaw me` | Passport identity |
| `hermes identyclaw list_sessions` | Cached hosts (no JWTs) |
| `hermes identyclaw request METHOD /api/path` | Bearer-injected API call — debug only; scripts/tools use `identyclaw_request` |
| `hermes identyclaw create_hola` / `verify_hola` | HOLA handshake (`@rodit/hola-client` / `@rodit/verify-hola`) |
| `hermes identyclaw encode_qr` / `decode_qr` | QR PNG / parse (`@rodit/hola-qr`) — face ≠ proof |
| `hermes identyclaw encode_mfsk` / `decode_mfsk` | 4-tone MFSK PCM or mono WAV (`@rodit/hola-mfsk` 0.1.2 PHY) |
| `npx hola-mfsk encode\|decode` | Audit WAV CLI shipped with the plugin (`hola-mfsk encode 'HOLA/…' proof.wav`) |
| `hermes identyclaw hash_file` | SHA-256 content hash (`raw` \| `jcs`) |
| `hermes identyclaw fetch_timestamp` | API quorum timestamp (`holanonce16ts` or `sign-hash`) |
| `hermes identyclaw sign_file` | Detached file-sign via `@rodit/sign-file` (`--claim`, `--use-sign-hash`) |
| `hermes identyclaw witness_hash` | Witness package (`claim.type=witness` + sign-hash) |
| `hermes identyclaw verify_file` | Verify via `@rodit/verify-signature` (+ optional `--rpc`) |
| `hermes identyclaw install-deps` | `npm ci` + auto-create NEAR account if missing |
| `hermes identyclaw sidecar start\|stop\|status\|ensure` | Sidecar lifecycle |

### File hashing & signing

Agent signs **locally** via npm `@rodit/sign-file` after an API watermark:

- **Authorship (default):** `GET /api/holanonce16ts` (HMAC `noncetsHex`; optional
  `blockHash` + `apiChallenge`)
- **Witness / content-bound:** `POST /api/filesign/sign-hash` (`--use-sign-hash`
  or `claim=witness` / `witness_hash`) — same fields plus optional
  `apiHashChallenge`

`fetch_timestamp` returns watermark material only (no agent signature).
Verification uses `@rodit/verify-signature`. Host login uses
`@rodit/rodit-auth-be` `login_server` (see `session.mjs` for Hermes JWT disk
cache only). Addressee is agent-chosen and embedded in the envelope. Profile:
`identyclaw.filesign.v1` (not X.509 / AdES).

```bash
hermes identyclaw hash_file --path ./report.bin
hermes identyclaw fetch_timestamp
hermes identyclaw fetch_timestamp --hash "$(jq -r .hash <<<"$(hermes identyclaw hash_file --path ./report.bin)")"
hermes identyclaw sign_file --path ./report.bin --addressee PEERTOKENID --out report.sig.json
hermes identyclaw witness_hash --path ./report.bin --addressee PEERTOKENID --out report.witness.json
hermes identyclaw verify_file --path ./report.bin --sig report.sig.json
# Optional NEAR Passport key + tip binding:
# hermes identyclaw verify_file --path ./report.bin --sig report.sig.json --rpc
```

Signing refuses when the watermark omits `blockHash` unless
`IDENTYCLAW_FILESIGN_ALLOW_LEGACY=1` or `--allow-legacy` (dev only).

Direct Node entrypoints still work for debugging:

```bash
node bin/idcp.mjs enroll
NEAR_CREDENTIALS_FILE_PATH=/path/to/near.json node bin/sidecar.mjs --port 9910
```

## Sidecar routes

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/health` | liveness |
| GET | `/v1/sessions` | cached session metadata (no JWTs) |
| POST | `/v1/logout` | peer `POST /api/logout` + clear cached JWT |
| GET | `/v1/own_passport` | `owner_id` / `token_id` / issuer from RoditClient |
| POST | `/v1/validate_jwt` | Passport JWT → `token_id` |
| POST | `/v1/login_server` | outbound peer login |
| POST | `/v1/authenticate_webhook` | Ed25519 webhook verify |
| GET/POST | `/api/login/timestamp`, `/api/login` | peer inbound login (challenge carries a single-use `nonce` — mandatory since rodit-auth-be 11.0.0) |
| POST | `/v1/hash_file` | `{ path, mode? }` → SHA-256 |
| POST | `/v1/fetch_timestamp` | `{ hash? }` → holanonce16ts or sign-hash watermark |
| POST | `/v1/sign_file` | path/hash + addressee (+ claim / useSignHash) → package |
| POST | `/v1/witness_hash` | path/hash + addressee → witness package |
| POST | `/v1/verify_file` | path/hash + package → machine + human report |

Binds **127.0.0.1** only. Never prints full JWTs from the CLI.

## Secrets / env

Layout under `$HERMES_HOME` (or `HERMES_APP_DIR` / `IDENTYCLAW_HOME`):

- `secrets/near-credentials/*.json` — NEAR key (from install-deps / enroll; keep one active)
- `secrets/near-credentials/.active` — basename of the live credentials file
- `secrets/identyclaw/jwt-*.txt` — cached host JWTs
- `NEAR_CREDENTIALS_FILE_PATH` — declared as `optional_env` (install may prompt; pins the live key)
- `NEAR_RPC_URL` — optional override. The plugin defaults to FastNear (`https://rpc.mainnet.fastnear.com`). Set this in process env or `$HERMES_HOME/.env` to use another RPC.

Minimal `$HERMES_HOME/.env`:

```bash
HERMES_HOME=/home/you/.hermes
NEAR_CREDENTIALS_FILE_PATH=/home/you/.hermes/secrets/near-credentials/<account>.json
IDENTYCLAW_AUTH_PORT=9910
IDENTYCLAW_HOOKS_PORT=9911
A2A_PUBLIC_URL=https://your.public.host
A2A_PORT=9900
```

Inbound JWT `aud` resolves from `RoditClient.getConfigOwnRodit().own_rodit.owner_id`.
`IDENTYCLAW_JWT_AUDIENCE` is an optional fallback only when the passport cannot load.

## Skill

Shipped via `ctx.register_skill("identyclaw", …)` — load with
`skill_view("identyclaw-auth:identyclaw")`. No separate `hermes skills install`.

## Requirements

- Node.js `>=22.19.0` and `npm` on PATH (or `IDENTYCLAW_NODE_BIN`)
- Hermes Agent with plugins enabled

<!-- discernible-io:product-links -->
## Links

Maintained by [Discernible](https://www.discernible.io/).

- **Product:** [discernible.io](https://www.discernible.io/)
- **Get a Passport:** [purchase.identyclaw.com](https://purchase.identyclaw.com) (buy once — no subscription)
- **Verify HOLA:** [verify.identyclaw.com](https://verify.identyclaw.com)
<!-- /discernible-io:product-links -->
