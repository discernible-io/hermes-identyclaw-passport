"""Shared paths and Node process helpers for the IdentyClaw auth plugin."""

from __future__ import annotations

import errno
import http.client
import json
import logging
import os
import shutil
import socket
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse
from typing import Any, Optional, Sequence

logger = logging.getLogger(__name__)

PLUGIN_ROOT = Path(__file__).resolve().parent
IDCP_SCRIPT = PLUGIN_ROOT / "bin" / "idcp.mjs"
SIDECAR_SCRIPT = PLUGIN_ROOT / "bin" / "sidecar.mjs"
PACKAGE_JSON = PLUGIN_ROOT / "package.json"

# Env keys the Node child is allowed to inherit from this process —
# non-secret configuration only. Identity / credential vars (sidecar token,
# NEAR account, private-key, credentials-file) are NOT inherited: they are
# set explicitly in _child_env() from the active profile (delta review
# 2026-12-15, item 2) so ambient env can never smuggle a credential in.
_CHILD_ENV_ALLOW = {
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TMP",
    "TEMP",
    "NODE_OPTIONS",
    "IDENTYCLAW_HOME",
    "HERMES_HOME",
    "HERMES_APP_DIR",
    "IDENTYCLAW_BASE_URL",
    "IDENTYCLAW_ALLOWED_BASE_URLS",
    "IDENTYCLAW_AUTH_HOST",
    "IDENTYCLAW_AUTH_PORT",
    "IDENTYCLAW_AUTH_HOST_ALLOW_NON_LOOPBACK",
    "IDENTYCLAW_SECRETS_DIR",
    "IDENTYCLAW_NODE_BIN",
    "NEAR_RPC_URL",
    "NEAR_CONTRACT_ID",
    "SECURITY_OPTIONS_LOGIN_MODE",
    "LOG_LEVEL",
    "SUPPRESS_NO_CONFIG_WARNING",
    "SUPPRESS_STRICTNESS_CHECK",
}


def _get_secret(name: str) -> str:
    """Credentials from the active Hermes profile secret_scope only.

    A miss means 'not configured' — no ambient process-env fallback.
    secret_scope is the audited credential source; an inherited env var is
    an unintended credential channel (delta review 2026-12-15, item 1).
    """
    try:
        from agent.secret_scope import get_secret

        val = get_secret(name)
    except Exception:
        val = None
    if val is not None and str(val).strip():
        return str(val).strip()
    return ""


def _env_config(name: str) -> str:
    """Non-secret configuration (host/port/home toggles): profile scope, then env.

    Never use for credentials — those must resolve via :func:`_get_secret` only.
    """
    val = _get_secret(name)
    if val:
        return val
    return (os.getenv(name) or "").strip()


def _read_dotenv_key(path: Path, key: str) -> str:
    """Read one KEY=value from a dotenv file. Does not import other keys."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        if name.startswith("export "):
            name = name[7:].strip()
        if name != key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1].strip()
        return value
    return ""


DEFAULT_NEAR_RPC_URL = "https://rpc.mainnet.fastnear.com"


def resolve_near_rpc_url() -> str:
    """Plugin/profile NEAR RPC: secret_scope/env, then $HERMES_HOME/.env, else FastNear."""
    configured = _env_config("NEAR_RPC_URL")
    if configured:
        return configured
    from_profile = _read_dotenv_key(hermes_home() / ".env", "NEAR_RPC_URL")
    return from_profile or DEFAULT_NEAR_RPC_URL


def hermes_home() -> Path:
    """Resolve the active Hermes profile home (per call, not launch-time)."""
    try:
        from hermes_constants import get_hermes_home

        home = get_hermes_home()
        if home:
            return Path(str(home)).expanduser().resolve()
    except Exception:
        pass
    raw = (
        os.getenv("IDENTYCLAW_HOME")
        or os.getenv("HERMES_APP_DIR")
        or os.getenv("HERMES_HOME")
        or ""
    ).strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".hermes").resolve()


def node_bin() -> str:
    override = (os.getenv("IDENTYCLAW_NODE_BIN") or "").strip()
    if override:
        return override
    return shutil.which("node") or "node"


def npm_bin() -> str:
    return shutil.which("npm") or "npm"


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _truthy(raw: str) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def auth_port() -> int:
    raw = (_env_config("IDENTYCLAW_AUTH_PORT") or "9910").strip() or "9910"
    try:
        return int(raw)
    except ValueError:
        return 9910


def auth_host() -> str:
    """Loopback-only unless IDENTYCLAW_AUTH_HOST_ALLOW_NON_LOOPBACK is set."""
    cleaned = (_env_config("IDENTYCLAW_AUTH_HOST") or "127.0.0.1").strip() or "127.0.0.1"
    if cleaned.lower() in _LOOPBACK_HOSTS:
        return cleaned
    if _truthy(_env_config("IDENTYCLAW_AUTH_HOST_ALLOW_NON_LOOPBACK")):
        return cleaned
    raise ValueError(
        f"IDENTYCLAW_AUTH_HOST={cleaned!r} is not loopback; set "
        "IDENTYCLAW_AUTH_HOST_ALLOW_NON_LOOPBACK=true to opt in "
        "(bearer token would otherwise leave the host)."
    )


def sidecar_base() -> str:
    return f"http://{auth_host()}:{auth_port()}"


def sidecar_socket_path() -> Path:
    override = (os.getenv("IDENTYCLAW_AUTH_SOCKET") or "").strip()
    if override:
        return Path(override).expanduser()
    port = auth_port()
    name = "identyclaw-auth.sock" if port == 9910 else f"identyclaw-auth-{port}.sock"
    return hermes_home() / "runtime" / name


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so a bearer token cannot be forwarded off-box."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(
            newurl,
            code,
            f"sidecar redirect refused ({code} → {newurl})",
            headers,
            fp,
        )


def _sidecar_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_path: str, timeout: float = 60.0):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = unix_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_path)
        self.sock = sock


def unix_open(path: Path, timeout: float = 1.5) -> bool:
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(path))
        sock.close()
        return True
    except OSError:
        return False


def _sidecar_urlopen(req: urllib.request.Request, timeout: float):
    sock_path = sidecar_socket_path()
    if sock_path.exists() and unix_open(sock_path, timeout=min(timeout, 1.5)):
        parsed = urlparse(req.full_url)
        conn = _UnixHTTPConnection(str(sock_path), timeout=timeout)
        headers = {k: v for k, v in req.header_items()}
        conn.request(req.get_method(), parsed.path or "/", body=req.data, headers=headers)
        resp = conn.getresponse()
        if resp.status >= 400:
            raise urllib.error.HTTPError(
                req.full_url, resp.status, resp.reason, resp.headers, resp
            )
        return resp
    return _sidecar_opener().open(req, timeout=timeout)


def sidecar_autostart_enabled() -> bool:
    # Default off — start via `hermes identyclaw sidecar start` / install path.
    raw = (os.getenv("IDENTYCLAW_SIDECAR_AUTOSTART") or "false").strip().lower()
    return raw in {"1", "true", "yes", "on"}


class SidecarSecretsError(RuntimeError):
    """Secrets dir is not writable and no host-provided token was set."""

    code = "SECRETS_READONLY"


def secrets_dir() -> Path:
    raw = (os.getenv("IDENTYCLAW_SECRETS_DIR") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return hermes_home() / "secrets"


def plugin_state_path() -> Path:
    return secrets_dir() / "identyclaw" / "plugin-state.json"


def sidecar_token_path() -> Path:
    return secrets_dir() / "identyclaw" / "sidecar-token"


def load_plugin_state() -> dict[str, Any]:
    path = plugin_state_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError, TypeError):
        return {}


def save_plugin_state(update: dict[str, Any]) -> Path:
    path = plugin_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    state = load_plugin_state()
    state.update(update)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def normalize_sidecar_token(raw: str) -> str:
    """Strip accidental shell/dotenv quoting so env and on-disk tokens match."""
    token = (raw or "").strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        token = token[1:-1].strip()
    return token


def load_or_create_sidecar_token() -> str:
    """Per-install bearer token for the localhost sidecar (0600 on disk)."""
    env = normalize_sidecar_token(_get_secret("IDENTYCLAW_SIDECAR_TOKEN") or "")
    if env:
        return env
    path = sidecar_token_path()
    try:
        if path.is_file():
            raw = path.read_text(encoding="utf-8")
            existing = normalize_sidecar_token(raw)
            if existing:
                if raw.strip() != existing:
                    try:
                        path.write_text(f"{existing}\n", encoding="utf-8")
                        os.chmod(path, 0o600)
                    except OSError:
                        pass
                return existing
    except OSError:
        pass
    import secrets

    token = secrets.token_urlsafe(32)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        path.write_text(f"{token}\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError as exc:
        if exc.errno in {errno.EROFS, errno.EACCES, errno.EPERM}:
            raise SidecarSecretsError(
                "SECRETS_READONLY: cannot write the sidecar bearer. "
                "Set IDENTYCLAW_SIDECAR_TOKEN from a host-provided secret mount "
                "(and NEAR_CREDENTIALS_FILE_PATH for the key)."
            ) from exc
        raise
    try:
        save_plugin_state({"sidecar_token_path": str(path)})
    except OSError as exc:
        if exc.errno not in {errno.EROFS, errno.EACCES, errno.EPERM}:
            raise
    return token


def run_dir() -> Path:
    path = hermes_home() / "run"
    path.mkdir(parents=True, exist_ok=True)
    return path


def log_dir() -> Path:
    path = hermes_home() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def pidfile_path() -> Path:
    return run_dir() / "identyclaw-auth.pid"


def sidecar_logfile() -> Path:
    return log_dir() / "identyclaw-auth.log"


def deps_installed() -> bool:
    return (PLUGIN_ROOT / "node_modules").is_dir() and PACKAGE_JSON.is_file()


def install_node_deps(*, omit_dev: bool = True) -> int:
    """Run npm ci inside the plugin directory (lockfile-only; no npm install fallback)."""
    del omit_dev  # kept for call-site compat; lockfile install does not use it
    npm = npm_bin()
    if not shutil.which(npm) and npm == "npm":
        logger.error("npm is not on PATH; install Node.js >= 22.19 and re-run")
        return 1
    if not PACKAGE_JSON.is_file():
        logger.error("package.json missing at %s", PACKAGE_JSON)
        return 1

    print(f"  $ cd {PLUGIN_ROOT} && {npm} ci")
    proc = subprocess.run([npm, "ci"], cwd=str(PLUGIN_ROOT), check=False)
    if proc.returncode != 0:
        logger.error(
            "npm ci failed in %s (exit %s). Fix package-lock.json / network; "
            "no npm install fallback (lockfile-only).",
            PLUGIN_ROOT,
            proc.returncode,
        )
        print(
            "  npm ci failed — refusing npm install fallback (lockfile-only). "
            "Fix the lockfile or Node install and re-run hermes identyclaw install-deps."
        )
    return int(proc.returncode)


def near_credentials_dir() -> Path:
    raw = (os.getenv("IDENTYCLAW_NEAR_CREDENTIALS_DIR") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return secrets_dir() / "near-credentials"


def list_near_credential_files() -> list[Path]:
    cred_dir = near_credentials_dir()
    if not cred_dir.is_dir():
        return []
    return sorted(cred_dir.glob("*.json"))


def active_near_credentials_marker() -> Path:
    return near_credentials_dir() / ".active"


def pin_active_near_credentials(credentials_path: str) -> Optional[str]:
    """Write near-credentials/.active so leftover files are not mistaken for the live key."""
    path = (credentials_path or "").strip()
    if not path:
        return None
    try:
        full = Path(path).expanduser().resolve()
        if not full.is_file() or full.suffix != ".json":
            return None
        cred_dir = near_credentials_dir()
        cred_dir.mkdir(parents=True, exist_ok=True)
        marker = active_near_credentials_marker()
        marker.write_text(f"{full.name}\n", encoding="utf-8")
        try:
            os.chmod(marker, 0o600)
        except OSError:
            pass
        return str(full)
    except OSError as exc:
        logger.warning("identyclaw-auth: could not pin .active credentials: %s", exc)
        return None


def resolve_active_near_credentials() -> Optional[str]:
    """Pick the canonical credentials file (secret/env → .active → sole/sorted file)."""
    existing = (_get_secret("NEAR_CREDENTIALS_FILE_PATH") or "").strip()
    if existing:
        path = Path(existing).expanduser()
        if path.is_file():
            return str(path.resolve())

    candidates = list_near_credential_files()
    if not candidates:
        return None

    marker = active_near_credentials_marker()
    if marker.is_file():
        try:
            name = marker.read_text(encoding="utf-8").strip()
            if name:
                pinned = near_credentials_dir() / (name if name.endswith(".json") else f"{name}.json")
                if pinned.is_file():
                    return str(pinned.resolve())
        except OSError:
            pass

    return str(candidates[0].resolve())


def ensure_near_credentials_env(*, mutate_process: bool = False) -> Optional[str]:
    """Resolve NEAR credentials for the active profile.

    Does not mutate process env by default (multi-profile gateways must not
    share one identity). Pass mutate_process=True only for explicit CLI enroll.
    """
    chosen = resolve_active_near_credentials()
    if not chosen:
        return None
    pin_active_near_credentials(chosen)
    if mutate_process:
        os.environ["NEAR_CREDENTIALS_FILE_PATH"] = chosen
        os.environ.setdefault("RODIT_NEAR_CREDENTIALS_SOURCE", "file")
    return chosen


def seed_near_credentials_into_state(credentials_path: str) -> bool:
    """Record credentials path in the plugin state file (not Hermes .env)."""
    path = (credentials_path or "").strip()
    if not path:
        return False
    try:
        save_plugin_state(
            {
                "NEAR_CREDENTIALS_FILE_PATH": path,
                "updated_at": __import__("datetime").datetime.utcnow().isoformat() + "Z",
            }
        )
        return True
    except OSError as exc:
        logger.warning("identyclaw-auth: could not update plugin state: %s", exc)
        return False


_PURCHASE_URL = "https://purchase.identyclaw.com"
_PASTE_HINT = (
    "Paste ONLY this account_id at the purchase page — "
    "ignore other *.json files under near-credentials/ "
    "(leftovers from prior installs are unsafe to mint to)."
)


def _print_account_id_banner(account_id: str, *, credentials: Optional[str] = None, already: bool = False) -> None:
    """Make the mint recipient unmistakable on first-run / reprint."""
    label = "already present" if already else "paste at purchase"
    print("")
    print("=" * 72)
    print(f"  NEAR account_id ({label})")
    print(f"  {_PASTE_HINT}")
    print("-" * 72)
    print(f"  {account_id}")
    print("=" * 72)
    print(f"  purchase: {_PURCHASE_URL}")
    if credentials:
        print(f"  credentials (NEAR_CREDENTIALS_FILE_PATH): {credentials}")
    extras = list_near_credential_files()
    if len(extras) > 1:
        print(
            f"  note: {len(extras)} credential files in {near_credentials_dir()} — "
            "use only the account_id / path printed above."
        )
    print("  Keep the credentials JSON private (0600). Never paste a private key or JWT.")
    print("")


def ensure_enrolled(*, quiet: bool = False) -> dict[str, Any]:
    """Create a NEAR implicit account when none is present (idempotent).

    Used by ``install-deps`` and best-effort plugin load so operators do not need
    a separate ``hermes identyclaw enroll`` step before purchase.
    Never creates a second account when any ``*.json`` already exists.
    """
    candidates = list_near_credential_files()
    existing = ensure_near_credentials_env(mutate_process=False)
    if existing or candidates:
        # Prefer the pinned/env path; fall back to first candidate without creating.
        # Never mutate process env — multi-profile gateways must not share one identity.
        credentials = existing or str(candidates[0].resolve())
        if not existing:
            pin_active_near_credentials(credentials)
        account_id = None
        try:
            raw = json.loads(Path(credentials).read_text(encoding="utf-8"))
            account_id = raw.get("account_id") or raw.get("implicit_account_id")
        except (OSError, json.JSONDecodeError, TypeError):
            pass
        payload: dict[str, Any] = {
            "ok": True,
            "already": True,
            "account_id": account_id,
            "credentials": credentials,
            "near_credentials_dir": str(near_credentials_dir()),
            "files": [p.name for p in candidates] if candidates else [Path(credentials).name],
            "purchase": _PURCHASE_URL,
            "next_human": (
                f"{_PASTE_HINT} Then: hermes identyclaw me"
            ),
        }
        if len(payload["files"]) > 1:
            payload["warning"] = (
                f"Multiple credential files present ({len(payload['files'])}). "
                "Use only the printed account_id / credentials path."
            )
        seed_near_credentials_into_state(credentials)
        if not quiet and account_id:
            _print_account_id_banner(account_id, credentials=credentials, already=True)
        return payload

    if not deps_installed():
        return {
            "ok": False,
            "error": "Node dependencies not installed",
            "hint": "Run: hermes identyclaw install-deps",
        }

    if not quiet:
        print("  Creating NEAR implicit account (none found)…")
    payload = run_idcp(["enroll"])
    if not isinstance(payload, dict):
        return {"ok": False, "error": "enroll returned unexpected payload", "raw": payload}

    credentials = ensure_near_credentials_env(mutate_process=False)
    if not credentials and payload.get("credentials"):
        credentials = str(payload["credentials"])
        pin_active_near_credentials(credentials)
    if credentials:
        payload["credentials"] = credentials
        seed_near_credentials_into_state(credentials)
        pin_active_near_credentials(credentials)

    account_id = payload.get("account_id")
    payload.setdefault("purchase", _PURCHASE_URL)
    payload.setdefault(
        "next_human",
        f"{_PASTE_HINT} Then: hermes identyclaw me",
    )
    if not quiet:
        if payload.get("ok") and account_id:
            _print_account_id_banner(
                str(account_id),
                credentials=credentials or payload.get("credentials"),
                already=False,
            )
        elif not payload.get("ok"):
            print(f"  Warning: enroll failed: {payload.get('error') or payload}")
    return payload


def _child_env() -> dict[str, str]:
    """Minimal env for Node children — no provider keys from the gateway process.

    Identity / credential vars are NOT inherited from this process's env:
    the sidecar token and the NEAR credentials-file path are set explicitly
    below from the active profile (delta review 2026-12-15, item 2). A
    profile without credentials yields a child with none — 'not configured' —
    never an ambient-env fallback.
    """
    home = str(hermes_home())
    env: dict[str, str] = {}
    for key in _CHILD_ENV_ALLOW:
        val = os.environ.get(key)
        if val is not None and val != "":
            env[key] = val
    env["HERMES_HOME"] = home
    env["IDENTYCLAW_HOME"] = home
    env.setdefault("HOME", os.environ.get("HOME") or home)
    env.setdefault("PATH", os.environ.get("PATH") or "/usr/bin:/bin")
    env["NEAR_RPC_URL"] = resolve_near_rpc_url()
    creds = ensure_near_credentials_env(mutate_process=False)
    if not creds:
        state = load_plugin_state()
        creds = str(state.get("NEAR_CREDENTIALS_FILE_PATH") or "").strip() or None
    if creds:
        env["NEAR_CREDENTIALS_FILE_PATH"] = creds
        env["CREDENTIALS_FILE_PATH"] = creds
        env.setdefault("RODIT_NEAR_CREDENTIALS_SOURCE", "file")
    token = load_or_create_sidecar_token()
    env["IDENTYCLAW_SIDECAR_TOKEN"] = token
    env.setdefault("SUPPRESS_NO_CONFIG_WARNING", "true")
    env.setdefault("SUPPRESS_STRICTNESS_CHECK", "true")
    env.setdefault("LOG_LEVEL", "error")
    return env


def run_idcp(argv: Sequence[str], *, timeout: Optional[float] = 120.0) -> dict[str, Any]:
    """Shell out to the plugin-owned Node idcp and parse JSON stdout."""
    if not IDCP_SCRIPT.is_file():
        return {"ok": False, "error": f"idcp missing at {IDCP_SCRIPT}"}
    if not deps_installed():
        return {
            "ok": False,
            "error": "Node dependencies not installed",
            "hint": "Run: hermes identyclaw install-deps",
        }

    cmd = [node_bin(), str(IDCP_SCRIPT), *argv]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(PLUGIN_ROOT),
            env=_child_env(),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return {
            "ok": False,
            "error": f"node binary not found ({node_bin()})",
            "hint": "Install Node.js >= 22.19 or set IDENTYCLAW_NODE_BIN",
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"idcp timed out after {timeout}s", "argv": list(argv)}

    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    if not stdout:
        return {
            "ok": False,
            "error": "idcp produced no stdout",
            "stderr": stderr,
            "exit_code": proc.returncode,
        }
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        # Some commands may print usage text; surface raw output.
        return {
            "ok": proc.returncode == 0,
            "raw": stdout,
            "stderr": stderr,
            "exit_code": proc.returncode,
        }
    if not isinstance(payload, dict):
        return {"ok": proc.returncode == 0, "result": payload, "exit_code": proc.returncode}
    payload.setdefault("ok", proc.returncode == 0)
    if proc.returncode != 0:
        payload.setdefault("exit_code", proc.returncode)
        if stderr:
            payload.setdefault("stderr", stderr)
    return payload


def _sidecar_headers(*, auth: bool = False) -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if auth:
        headers["Authorization"] = f"Bearer {load_or_create_sidecar_token()}"
        headers["Content-Type"] = "application/json"
    return headers


_SIDECAR_SERVICE = "hermes-identyclaw-auth"


def tcp_open(host: str, port: int, timeout: float = 1.5) -> bool:
    """True only when a TCP handshake to host:port succeeds."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def fetch_health(timeout: float = 2.0) -> Optional[dict[str, Any]]:
    try:
        req = urllib.request.Request(
            sidecar_base().rstrip("/") + "/health",
            headers=_sidecar_headers(auth=False),
            method="GET",
        )
        with _sidecar_urlopen(req, timeout=timeout) as resp:  # noqa: S310 — localhost
            data = json.loads(resp.read().decode("utf-8"))
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def interpret_sidecar_liveness(
    *,
    socket_open: bool,
    health_body: Optional[dict[str, Any]],
    pid: Optional[int],
    pid_alive: bool,
) -> dict[str, Any]:
    """Health is the live socket, never the pidfile.

    A stale pidfile used to report healthy:true while the process was dead.
    """
    body = health_body if isinstance(health_body, dict) else None
    http_ok = bool(body and body.get("ok") is True)
    service = str(body.get("service") or "") if body else ""
    identity_ok = http_ok and (not service or service == _SIDECAR_SERVICE)
    healthy = bool(socket_open and identity_ok)
    return {
        "healthy": healthy,
        "liveness": "socket",
        "socket_open": bool(socket_open),
        "stale_pidfile": bool(pid is not None and not pid_alive),
        "service": service or None,
        "api": body.get("api") if body else None,
        "login_server": body.get("login_server") if body else None,
    }


def sidecar_health(timeout: float = 2.0) -> bool:
    listening = unix_open(sidecar_socket_path(), timeout=min(timeout, 1.5)) or tcp_open(
        auth_host(), auth_port(), timeout=min(timeout, 1.5)
    )
    body = fetch_health(timeout) if listening else None
    return bool(
        interpret_sidecar_liveness(
            socket_open=listening,
            health_body=body,
            pid=None,
            pid_alive=True,
        )["healthy"]
    )


def sidecar_request(
    method: str,
    path: str,
    *,
    body: Optional[dict[str, Any]] = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Authenticated JSON call to the localhost sidecar (not /health)."""
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = _sidecar_headers(auth=True)
    if body is None and method.upper() == "GET":
        headers.pop("Content-Type", None)
    req = urllib.request.Request(
        sidecar_base().rstrip("/") + path,
        data=data,
        headers=headers,
        method=method.upper(),
    )
    try:
        with _sidecar_urlopen(req, timeout=timeout) as resp:  # noqa: S310 — localhost
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read().decode("utf-8"))
        except Exception:
            payload = {"ok": False, "error": str(e), "status": e.code}
        if isinstance(payload, dict):
            payload.setdefault("ok", False)
            return payload
        return {"ok": False, "error": str(e), "status": e.code}


_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _is_mutating_method(method: str) -> bool:
    return str(method or "").upper() in _MUTATING_METHODS


def _sidecar_send_never_started(exc: BaseException) -> bool:
    """True when the localhost sidecar never accepted the request bytes."""
    if isinstance(exc, ConnectionRefusedError):
        return True
    reason: Any = exc
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason if exc.reason is not None else exc
    if isinstance(reason, ConnectionRefusedError):
        return True
    err_no = getattr(reason, "errno", None)
    # ECONNRESET can happen after a send; only refused/missing sockets mean
    # the request never started.
    if err_no in {errno.ECONNREFUSED, errno.ENOENT}:
        return True
    msg = str(reason or exc).lower()
    return "connection refused" in msg or "no such file" in msg


def sidecar_result_unknown(
    method: str,
    path: str,
    detail: str,
) -> dict[str, Any]:
    """Mutation may have committed; caller must re-read observed state."""
    return {
        "ok": False,
        "code": "SIDECAR_RESULT_UNKNOWN",
        "error": (
            f"sidecar {str(method).upper()} {path} did not return a result "
            f"({detail}); re-read observed state before retrying"
        ),
        "method": str(method).upper(),
        "path": path,
    }


def host_request(
    method: str,
    path: str,
    *,
    body: Optional[str] = None,
    base: Optional[str] = None,
    probe: Optional[str] = None,
    timeout: Optional[float] = None,
) -> dict[str, Any]:
    """Host API call on the sidecar's warm RoditClient session when it is up.

    Falls back to a local idcp (cold RoditClient init per process) when the
    sidecar is down or predates POST /v1/request.

    probe: cheap absolute path (e.g. a version/tip endpoint) that change-gates
    the call — when its response is unchanged since the last identical
    request, the sidecar replays the cached result (unchanged: true). Only
    honored on the sidecar path; the idcp fallback always runs the real call.
    """
    try:
        healthy = sidecar_health()
    except (OSError, ValueError):
        healthy = False
    if healthy:
        payload: dict[str, Any] = {"method": method, "path": path}
        if body:
            payload["body"] = body
        if base:
            payload["baseUrl"] = base
        if probe:
            payload["probe"] = probe
        if timeout and float(timeout) > 0:
            payload["timeoutMs"] = int(float(timeout) * 1000)
        http_timeout = float(timeout) + 5.0 if timeout and float(timeout) > 0 else 120.0
        try:
            result = sidecar_request(
                "POST", "/v1/request", body=payload, timeout=http_timeout
            )
        except (OSError, ValueError) as exc:
            if _is_mutating_method(method) and not _sidecar_send_never_started(exc):
                return sidecar_result_unknown(method, path, str(exc) or type(exc).__name__)
            result = None
        stale_sidecar = isinstance(result, dict) and result.get("error") == "not found"
        if isinstance(result, dict) and not stale_sidecar:
            return result

    argv = ["request", method, path]
    if body:
        argv.extend(["--body", body])
    if base:
        argv.extend(["--base", base])
    if timeout and float(timeout) > 0:
        return run_idcp(argv, timeout=timeout)
    return run_idcp(argv)


def sidecar_route_or_idcp(
    method: str,
    route: str,
    payload: Optional[dict[str, Any]],
    argv: Sequence[str],
    *,
    timeout: Optional[float] = 120.0,
) -> dict[str, Any]:
    """Sidecar-first tool call: run the operation on the warm sidecar.

    Falls back to a local idcp (cold RoditClient init per process) when the
    sidecar is down or predates the route — the same policy as host_request,
    applied to every tool operation with a sidecar route. GET routes pass
    payload=None.
    """
    try:
        healthy = sidecar_health()
    except (OSError, ValueError):
        healthy = False
    if healthy:
        try:
            result = sidecar_request(method, route, body=payload, timeout=timeout)
        except (OSError, ValueError) as exc:
            if _is_mutating_method(method) and not _sidecar_send_never_started(exc):
                return sidecar_result_unknown(method, route, str(exc) or type(exc).__name__)
            result = None
        stale_sidecar = isinstance(result, dict) and result.get("error") == "not found"
        if isinstance(result, dict) and not stale_sidecar:
            return result
    return run_idcp(argv, timeout=timeout)


def read_pid() -> Optional[int]:
    path = pidfile_path()
    if not path.is_file():
        return None
    try:
        raw = path.read_text(encoding="utf-8").strip()
        return int(raw) if raw else None
    except (OSError, ValueError):
        return None


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def sidecar_status() -> dict[str, Any]:
    pid = read_pid()
    alive = bool(pid and pid_alive(pid))
    listening = tcp_open(auth_host(), auth_port())
    body = fetch_health() if listening else None
    judged = interpret_sidecar_liveness(
        socket_open=listening,
        health_body=body,
        pid=pid,
        pid_alive=alive,
    )
    return {
        "ok": judged["healthy"],
        "healthy": judged["healthy"],
        "liveness": "socket",
        "socket_open": judged["socket_open"],
        "stale_pidfile": judged["stale_pidfile"],
        "service": judged["service"],
        "api": judged["api"],
        "login_server": judged["login_server"],
        "base": sidecar_base(),
        "port": auth_port(),
        "host": auth_host(),
        "pid": pid,
        "pid_alive": alive,
        "pidfile": str(pidfile_path()),
        "deps_installed": deps_installed(),
        "autostart": sidecar_autostart_enabled(),
    }


def start_sidecar(*, foreground: bool = False) -> dict[str, Any]:
    if sidecar_health():
        return {"ok": True, "already": True, **sidecar_status()}

    if not deps_installed():
        return {
            "ok": False,
            "error": "Node dependencies not installed",
            "hint": "Run: hermes identyclaw install-deps",
        }

    if not SIDECAR_SCRIPT.is_file():
        return {"ok": False, "error": f"sidecar missing at {SIDECAR_SCRIPT}"}

    pid = read_pid()
    if pid and pid_alive(pid) and not sidecar_health():
        # Stale listener race — still report so ops can stop/restart.
        return {
            "ok": False,
            "error": f"pidfile points at live pid {pid} but /health failed",
            "hint": "hermes identyclaw sidecar stop && hermes identyclaw sidecar start",
            **sidecar_status(),
        }

    ensure_near_credentials_env(mutate_process=False)
    try:
        load_or_create_sidecar_token()
    except SidecarSecretsError as exc:
        return {"ok": False, "code": SidecarSecretsError.code, "error": str(exc)}
    port = auth_port()
    env = _child_env()
    env["IDENTYCLAW_AUTH_PORT"] = str(port)
    cmd = [node_bin(), str(SIDECAR_SCRIPT), "--port", str(port)]

    if foreground:
        proc = subprocess.run(cmd, cwd=str(PLUGIN_ROOT), env=env, check=False)
        return {"ok": proc.returncode == 0, "exit_code": proc.returncode}

    logfile = sidecar_logfile()
    log_fh = open(logfile, "a", encoding="utf-8")  # noqa: SIM115 — kept open for daemon
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(PLUGIN_ROOT),
            env=env,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except FileNotFoundError:
        log_fh.close()
        return {
            "ok": False,
            "error": f"node binary not found ({node_bin()})",
            "hint": "Install Node.js >= 22.19 or set IDENTYCLAW_NODE_BIN",
        }
    finally:
        # Child holds the fd; parent can close its copy.
        try:
            log_fh.close()
        except Exception:
            pass

    pidfile_path().write_text(f"{proc.pid}\n", encoding="utf-8")
    # Brief readiness wait
    for _ in range(20):
        if sidecar_health():
            return {
                "ok": True,
                "started": True,
                "pid": proc.pid,
                "log": str(logfile),
                **{k: v for k, v in sidecar_status().items() if k != "ok"},
            }
        if proc.poll() is not None:
            break
        try:
            import time

            time.sleep(0.15)
        except Exception:
            break

    detail = _log_tail(logfile)
    code = "EADDRINUSE" if "EADDRINUSE" in detail else "SIDECAR_NOT_HEALTHY"
    error = (
        f"EADDRINUSE: port {port} is already bound (orphan sidecar?). "
        "Stop the listener or set IDENTYCLAW_AUTH_PORT."
        if code == "EADDRINUSE"
        else "Sidecar did not become healthy"
    )
    return {
        "ok": False,
        "code": code,
        "error": error,
        "pid": proc.pid,
        "log": str(logfile),
        "log_tail": detail[-500:] if detail else "",
        "hint": "Check NEAR_CREDENTIALS_FILE_PATH and the log file",
        **{k: v for k, v in sidecar_status().items() if k not in {"ok", "error"}},
    }


def _log_tail(path: Path, limit: int = 2000) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text[-limit:]


def stop_sidecar() -> dict[str, Any]:
    pid = read_pid()
    stopped = False
    if pid and pid_alive(pid):
        try:
            os.kill(pid, 15)
            stopped = True
        except OSError as exc:
            return {"ok": False, "error": f"failed to signal pid {pid}: {exc}"}
    try:
        if pidfile_path().is_file():
            pidfile_path().unlink()
    except OSError:
        pass
    return {
        "ok": True,
        "stopped": stopped,
        "pid": pid,
        "healthy": sidecar_health(),
    }


def ensure_sidecar_running() -> dict[str, Any]:
    """Start the sidecar when autostart is enabled and /health is down."""
    if sidecar_health():
        return {"ok": True, "already": True, **sidecar_status()}
    if not sidecar_autostart_enabled():
        return {
            "ok": False,
            "error": "Auth sidecar is not running",
            "hint": "hermes identyclaw sidecar start  (or enable IDENTYCLAW_SIDECAR_AUTOSTART)",
            **sidecar_status(),
        }
    return start_sidecar()
