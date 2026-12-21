/**
 * Localhost sidecar request gates (bearer token, Host, Content-Type)
 * and IdentyClaw API base-URL allowlisting.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { defaultBaseUrl, ensureSecretsLayout, identyclawSecretsDir } from "./paths.mjs";

const DEFAULT_API = "https://api.identyclaw.com";

export function sidecarTokenPath() {
  return path.join(identyclawSecretsDir(), "sidecar-token");
}

/**
 * Strip accidental shell/dotenv quoting. A token file written as
 * ``"_raw_"`` (quotes included) will not match ``IDENTYCLAW_SIDECAR_TOKEN``
 * after dotenv unquotes the env value — every Passport route then 401s.
 */
export function normalizeSidecarToken(raw) {
  let token = String(raw || "").trim();
  if (
    (token.startsWith('"') && token.endsWith('"')) ||
    (token.startsWith("'") && token.endsWith("'"))
  ) {
    token = token.slice(1, -1).trim();
  }
  return token;
}

/** Load or create a per-install random bearer token (0600). */
export function loadOrCreateSidecarToken({ tokenPath = sidecarTokenPath() } = {}) {
  const fromEnv = normalizeSidecarToken(process.env.IDENTYCLAW_SIDECAR_TOKEN || "");
  if (fromEnv) return fromEnv;

  try {
    ensureSecretsLayout();
  } catch (err) {
    if (err?.code === "SECRETS_READONLY") {
      const wrapped = new Error(
        "SECRETS_READONLY: secrets dir is not writable and IDENTYCLAW_SIDECAR_TOKEN is unset. " +
          "Mount the host secret and export IDENTYCLAW_SIDECAR_TOKEN."
      );
      wrapped.code = "SECRETS_READONLY";
      wrapped.cause = err;
      throw wrapped;
    }
    throw err;
  }
  try {
    if (fs.existsSync(tokenPath)) {
      const existing = normalizeSidecarToken(fs.readFileSync(tokenPath, "utf8"));
      if (existing) {
        // Self-heal a quoted on-disk token so env and file stay aligned.
        if (fs.readFileSync(tokenPath, "utf8").trim() !== existing) {
          try {
            fs.writeFileSync(tokenPath, `${existing}\n`, {
              encoding: "utf8",
              mode: 0o600,
            });
            fs.chmodSync(tokenPath, 0o600);
          } catch {
            /* best-effort rewrite */
          }
        }
        return existing;
      }
    }
  } catch {
    /* recreate below */
  }

  const token = crypto.randomBytes(32).toString("base64url");
  try {
    fs.mkdirSync(path.dirname(tokenPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(tokenPath, `${token}\n`, { encoding: "utf8", mode: 0o600 });
    try {
      fs.chmodSync(tokenPath, 0o600);
    } catch {
      /* best-effort */
    }
  } catch (err) {
    if (err?.code === "EROFS" || err?.code === "EACCES" || err?.code === "EPERM" || err?.code === "SECRETS_READONLY") {
      const wrapped = new Error(
        "SECRETS_READONLY: cannot write the sidecar bearer. " +
          "This sandbox's secrets dir is not writable — set IDENTYCLAW_SIDECAR_TOKEN " +
          "from a host-provided mount (and NEAR_CREDENTIALS_FILE_PATH for the key)."
      );
      wrapped.code = "SECRETS_READONLY";
      wrapped.cause = err;
      throw wrapped;
    }
    throw err;
  }
  return token;
}

export function extractBearerToken(req) {
  const raw = req?.headers?.authorization || req?.headers?.Authorization || "";
  const m = String(raw).match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : "";
}

export function assertSidecarAuthorized(req, expectedToken) {
  const got = extractBearerToken(req);
  if (!expectedToken || !got || got !== expectedToken) {
    const err = new Error("unauthorized");
    err.code = "UNAUTHORIZED";
    err.status = 401;
    throw err;
  }
}

/** Reject Host other than 127.0.0.1:<port> / localhost:<port>. */
export function assertLocalhostHost(req, { port } = {}) {
  const hostHeader = String(req?.headers?.host || "").trim().toLowerCase();
  if (!hostHeader) {
    const err = new Error("missing Host");
    err.code = "BAD_HOST";
    err.status = 400;
    throw err;
  }
  const expectedPort = port != null ? String(port) : null;
  const allowed = expectedPort
    ? new Set([
        `127.0.0.1:${expectedPort}`,
        `localhost:${expectedPort}`,
        "127.0.0.1",
        "localhost",
      ])
    : new Set(["127.0.0.1", "localhost"]);
  if (!allowed.has(hostHeader)) {
    const err = new Error(`refusing Host ${hostHeader}`);
    err.code = "BAD_HOST";
    err.status = 400;
    throw err;
  }
}

/** Require Content-Type: application/json on requests with a body method. */
export function assertJsonContentType(req) {
  const method = String(req?.method || "GET").toUpperCase();
  if (!["POST", "PUT", "PATCH"].includes(method)) return;
  const ct = String(req?.headers?.["content-type"] || "").split(";")[0].trim().toLowerCase();
  if (ct !== "application/json") {
    const err = new Error("Content-Type must be application/json");
    err.code = "UNSUPPORTED_MEDIA_TYPE";
    err.status = 415;
    throw err;
  }
}

/**
 * Allowed IdentyClaw API bases for host-login / ensure_session.
 * IDENTYCLAW_BASE_URL plus optional comma-list IDENTYCLAW_ALLOWED_BASE_URLS.
 */
export function allowedApiBaseUrls() {
  const primary = defaultBaseUrl() || DEFAULT_API;
  const extras = String(process.env.IDENTYCLAW_ALLOWED_BASE_URLS || "")
    .split(",")
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter(Boolean);
  const set = new Set([primary.replace(/\/+$/, ""), DEFAULT_API, ...extras]);
  return [...set];
}

export function normalizeBaseUrl(url) {
  return String(url || "")
    .trim()
    .replace(/\/+$/, "");
}

export function assertAllowedApiBaseUrl(url) {
  const base = normalizeBaseUrl(url) || defaultBaseUrl();
  const allowed = allowedApiBaseUrls();
  if (!allowed.includes(base)) {
    const err = new Error(
      `baseUrl not allowed (use IDENTYCLAW_BASE_URL / IDENTYCLAW_ALLOWED_BASE_URLS): ${base}`
    );
    err.code = "BASE_URL_NOT_ALLOWED";
    err.status = 400;
    throw err;
  }
  return base;
}
