/**
 * Hermes host-session glue: disk JWT cache under $HERMES_HOME/secrets.
 *
 * Session lifecycle (login, New-Token renewal, 401 re-login) is owned by
 * @rodit/rodit-auth-be RoditClient; hostTokenStore persists its tokens in the
 * jwt-<host>.txt cache so short-lived idcp processes share the sidecar's session.
 */
import {
  defaultBaseUrl,
  loadNearCredentials,
  saveJwt,
  clearJwt,
  loadJwt,
  loadSessionsMeta,
  ensureSecretsLayout,
} from "./paths.mjs";
import { getHostSessionClient } from "./rodit.mjs";
import { assertAllowedApiBaseUrl } from "./local-auth.mjs";

/**
 * Host-side API login. Returns metadata only (never prints full JWT).
 * baseUrl must be IDENTYCLAW_BASE_URL (or an owner allowlisted host).
 * credentialsPath is ignored from callers — resolved from the profile home.
 */
export async function ensureSession({
  baseUrl = defaultBaseUrl(),
  credentialsPath = null,
  force = false,
} = {}) {
  ensureSecretsLayout();
  baseUrl = assertAllowedApiBaseUrl(baseUrl);
  // Never honor a caller-supplied credentials path for host login.
  void credentialsPath;
  const existing = loadJwt(baseUrl);
  if (existing && !force) {
    const meta = loadSessionsMeta()[baseUrl] || {};
    return {
      ok: true,
      reused: true,
      baseUrl,
      jwt_length: existing.length,
      tokenId: meta.tokenId || null,
      accountid: meta.accountid || null,
      jwt_path: meta.jwt_path || null,
    };
  }

  const creds = loadNearCredentials(null);
  const client = await getHostSessionClient();
  // Federated targets are MITM-checked by the SDK (rodit_subjectuniqueidentifier_url).
  const login = await client.login_server({ apiEndpoint: baseUrl });
  if (!login?.jwt_token) {
    throw new Error("login_server returned no jwt_token");
  }

  let tokenId = null;
  try {
    const meRes = await client.request("GET", "/api/me/identity", null, {
      baseUrl,
      autoRefresh: false,
      fullResponse: true,
    });
    if (meRes.ok && meRes.body && typeof meRes.body === "object") {
      tokenId = meRes.body.tokenId || meRes.body.token_id || meRes.body.roditid || null;
    }
  } catch {
    /* optional */
  }
  if (!tokenId) {
    try {
      tokenId = (await client.getConfigOwnRodit())?.own_rodit?.token_id || null;
    } catch {
      /* optional */
    }
  }

  // Prefer the fresh login result: after login_server the disk cache may still
  // hold the pre-mint token (SDK store write missed / second process rotated
  // the session in between). Re-saving that stale token makes `--force` look
  // healthy while the session stays dead server-side (session_not_found).
  const jwt = login.jwt_token || loadJwt(baseUrl);
  const jwt_path = saveJwt(jwt, baseUrl, {
    tokenId,
    accountid: creds.accountid,
  });

  return {
    ok: true,
    reused: false,
    baseUrl,
    jwt_length: jwt.length,
    tokenId,
    accountid: creds.accountid,
    jwt_path,
  };
}

/**
 * Purge a server-side-dead cached session, then cold-remint.
 *
 * A cached host JWT dies when the gate rotates/invalidates its RODiT session
 * (expiry, sidecar restart, parallel mint — 401 session_not_found /
 * INVALIDATED_TOKEN). Reminting alone is not enough: ensureSession may re-save
 * the stale disk token. Purging first (jwt-<host>.txt + sessions.json entry)
 * guarantees the fresh login_server token is what gets persisted. Callers
 * retry the failed request exactly once on the reminted token.
 */
export async function remintSession({ baseUrl = defaultBaseUrl() } = {}) {
  baseUrl = assertAllowedApiBaseUrl(baseUrl);
  try {
    clearJwt(baseUrl);
  } catch {
    /* best-effort: read-only mounts still remint in memory */
  }
  return ensureSession({ baseUrl, force: true });
}

export async function apiRequest({
  method = "GET",
  path,
  body = null,
  baseUrl = defaultBaseUrl(),
  refreshOn401 = true,
  timeoutMs = null,
} = {}) {
  if (!path || !path.startsWith("/")) {
    throw new Error("path must be an absolute API path, e.g. /api/me/identity");
  }
  baseUrl = assertAllowedApiBaseUrl(baseUrl);
  const methodUpper = String(method || "GET").toUpperCase();
  let data = body;
  if (typeof data === "string") {
    try {
      data = JSON.parse(data);
    } catch {
      throw new Error("body must be JSON");
    }
  }
  // Body-less mutations still send {} — APIs that require a JSON
  // Content-Type (e.g. /api/logout) otherwise answer 415.
  if (data == null && ["POST", "PUT", "PATCH"].includes(methodUpper)) {
    data = {};
  }

  const client = await getHostSessionClient();
  // rodit-auth-be owns 401 store-reread and re-login. Pass timeout
  // as a single AbortSignal; do not wrap a second plugin remint loop.
  const roptions = {
    baseUrl,
    autoRefresh: refreshOn401,
    fullResponse: true,
    headers: { accept: "application/json" },
  };
  let timedOut = null;
  let timer = null;
  if (timeoutMs && Number(timeoutMs) > 0) {
    const controller = new AbortController();
    timer = setTimeout(
      () => {
        timedOut = `request timed out after ${timeoutMs}ms`;
        controller.abort(new Error(timedOut));
      },
      Number(timeoutMs)
    );
    roptions.signal = controller.signal;
  }
  let res;
  try {
    res = await client.request(methodUpper, path, data, roptions);
  } catch (err) {
    if (timedOut) {
      throw new Error(timedOut);
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
  }
  // Gate 4.0.10 still answers a corrupted cached JWT with 403 INVALID_TOKEN
  // (signature verification failed), not 401. Remint once for that code only.
  // Other 403s (NOT_OWNER, INVALID_SIGNATURE, CAS_*) stay permission failures.
  if (refreshOn401 && isInvalidTokenRejection(res)) {
    try {
      await client.refreshToken({ baseUrl, preferLogin: true });
    } catch {
      return {
        ok: res.ok,
        status: res.status,
        baseUrl,
        path,
        body: res.body ?? "",
      };
    }
    try {
      res = await client.request(methodUpper, path, data, {
        ...roptions,
        autoRefresh: false,
      });
    } catch (err) {
      if (timedOut) {
        throw new Error(timedOut);
      }
      throw err;
    }
  }
  return {
    ok: res.ok,
    status: res.status,
    baseUrl,
    path,
    body: res.body ?? "",
  };
}

export function apiErrorCode(body) {
  if (!body) return "";
  if (typeof body === "string") {
    try {
      return apiErrorCode(JSON.parse(body));
    } catch {
      return "";
    }
  }
  if (typeof body === "object") {
    return String(body.error?.code || body.code || "");
  }
  return "";
}

/** True when the gate rejected the cached JWT itself, regardless of 401 vs 403. */
export function isInvalidTokenRejection(res) {
  return Number(res?.status) === 403 && apiErrorCode(res?.body) === "INVALID_TOKEN";
}

export async function me(baseUrl = defaultBaseUrl()) {
  return apiRequest({ method: "GET", path: "/api/me/identity", baseUrl });
}

export function listSessions() {
  const sessions = loadSessionsMeta();
  return {
    ok: true,
    sessions: Object.entries(sessions).map(([baseUrl, meta]) => ({
      baseUrl,
      jwt_length: meta.jwt_length,
      tokenId: meta.tokenId || null,
      accountid: meta.accountid || null,
      updated_at: meta.updated_at || null,
    })),
  };
}

/**
 * True when the API rejected the JWT because its login session was rotated or
 * invalidated server-side (any second login for the same RODiT — sidecar
 * restart, parallel mint — answers 401 INVALIDATED_TOKEN / session_not_found).
 * Callers should force a fresh ensure_session and retry once.
 */
export function isInvalidatedSessionError(err) {
  const msg = String(err?.message || "");
  return (
    /INVALIDATED_TOKEN|session_not_found/i.test(msg) || /HTTP 401\b/.test(msg)
  );
}

/**
 * Invalidate the host-login JWT via POST /api/logout, then drop the local cache.
 * Skips the remote call when no JWT is cached. Never remints on 401.
 */
export async function logout({ baseUrl = defaultBaseUrl() } = {}) {
  baseUrl = assertAllowedApiBaseUrl(baseUrl);
  const jwt = loadJwt(baseUrl);
  let remote = { attempted: false, ok: false, status: null, body: null };

  if (jwt) {
    remote.attempted = true;
    try {
      const res = await fetch(`${baseUrl}/api/logout`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${jwt}`,
          accept: "application/json",
        },
      });
      const text = await res.text();
      let body = null;
      try {
        body = JSON.parse(text);
      } catch {
        body = text || null;
      }
      remote = {
        attempted: true,
        ok: res.ok,
        status: res.status,
        body,
      };
      if (!res.ok) {
        throw new Error(
          `POST /api/logout failed (${res.status}): ${
            typeof body === "string" ? body : JSON.stringify(body)
          }`
        );
      }
    } catch (err) {
      // Still wipe local cache so the client is logged out even if the peer
      // already dropped the session or is unreachable.
      const cleared = clearJwt(baseUrl);
      return {
        ok: false,
        ...cleared,
        remote,
        error: err?.message || String(err),
      };
    }
  }

  const cleared = clearJwt(baseUrl);
  return { ok: true, ...cleared, remote };
}
