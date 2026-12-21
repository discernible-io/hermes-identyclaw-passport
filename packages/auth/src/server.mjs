/**
 * Localhost-only HTTP sidecar for Hermes Python platforms.
 *
 * Routes:
 *   GET  /health
 *   GET  /v1/sessions
 *   POST /v1/logout           { baseUrl? } → { ok, cleared, baseUrl, remote }
 *   POST /v1/request          { method, path, body?, baseUrl?, probe?, timeoutMs? }
 *                               → { ok, status, baseUrl, path, body, unchanged, probe? }
 *                               (host API call on the warm RoditClient session;
 *                                probe = cheap path that change-gates the call —
 *                                when the probe response is stable, the cached
 *                                previous result replays with unchanged:true)
 *   GET  /v1/own_passport     → { ok, owner_id, token_id, issuer, webhook_url }
 *   POST /v1/validate_jwt     { token } → { valid, identity/token_id, … }
 *                               (aud/iss from RoditClient.getConfigOwnRodit)
 *   POST /v1/login_server     { apiEndpoint? } → { ok, jwt_token, jwt_length, token_id }
 *   POST /v1/authenticate_webhook
 *        { payload, signature, timestamp, publicKey } → { isValid, … }
 *   GET  /api/login/timestamp → { timestamp, timestamp_iso, nonce }
 *   POST /api/login          (peer inbound login via RoditClient.login_client)
 *   POST /v1/hash_file       { path, mode? }
 *   POST /v1/fetch_timestamp { hash?, baseUrl? }  → holanonce16ts or sign-hash watermark
 *   POST /v1/sign_file       { path?, hash?, mode?, addressee, claim?, claimStatement?,
 *                              useSignHash?, baseUrl?, allowLegacy? }
 *   POST /v1/witness_hash    { path?, hash?, mode?, addressee, claimStatement?, baseUrl? }
 *   POST /v1/verify_file     { path?, hash?, package|sig, apiPublicKey?, expectedAddressee? }
 */
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {
  getServerClient,
  getClientClient,
  getAuthServices,
  validateInboundJwt,
  resolveOwnPassport,
  loginServerToPeer,
  wrapExpressLikeResponse,
  extractWebhookSignerKey,
  extractWebhookSessionId,
  applyLoginMode,
  createLoginTimestampChallenge,
} from "./lib/rodit.mjs";
import { listSessions, ensureSession, logout, apiRequest } from "./lib/session.mjs";
import { ensureRoditCredentialEnv, defaultBaseUrl } from "./lib/paths.mjs";
import {
  hashFile,
  signFile,
  verifyFile,
  fetchTimestamp,
  witnessFile,
} from "./lib/file-sign.mjs";
import {
  assertAllowedApiBaseUrl,
  assertJsonContentType,
  assertLocalhostHost,
  assertSidecarAuthorized,
  loadOrCreateSidecarToken,
} from "./lib/local-auth.mjs";
import { healthPayload, versionMismatchBody } from "./lib/sidecar-api.mjs";
import {
  assertLocalCaller,
  peerCheckEnabled,
  sidecarSocketPath,
} from "./lib/peer-cred.mjs";
import { appDir } from "./lib/paths.mjs";
import {
  ProbeCache,
  normalizeProbe,
  probeCacheKey,
  resolveWithProbe,
} from "./lib/probe-cache.mjs";

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = Number(process.env.IDENTYCLAW_AUTH_PORT || 9910);
// Change-gate cache for probed /v1/request calls (per sidecar process).
const probeCache = new ProbeCache({ maxEntries: 64 });

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Length", Buffer.byteLength(body));
  res.end(body);
}

async function readJsonBody(req, maxBytes = 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      const err = new Error("payload too large");
      err.code = "PAYLOAD_TOO_LARGE";
      throw err;
    }
    chunks.push(buf);
  }
  if (!chunks.length) return {};
  const text = Buffer.concat(chunks).toString("utf8");
  if (!text.trim()) return {};
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid JSON body");
  }
  return parsed;
}

async function readRawBody(req, maxBytes = 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      const err = new Error("payload too large");
      err.code = "PAYLOAD_TOO_LARGE";
      throw err;
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function pathname(url) {
  try {
    return new URL(url, "http://127.0.0.1").pathname;
  } catch {
    return url.split("?")[0] || "/";
  }
}

export function createAuthServer({
  host = DEFAULT_HOST,
  port = DEFAULT_PORT,
  token = null,
  peerCheck = false,
  allowPids = null,
} = {}) {
  ensureRoditCredentialEnv();
  applyLoginMode(process.env.SECURITY_OPTIONS_LOGIN_MODE || "promiscuous");
  const sidecarToken = token || loadOrCreateSidecarToken();

  const server = http.createServer(async (req, res) => {
    const path = pathname(req.url || "/");
    const method = (req.method || "GET").toUpperCase();
    const listenPort = () => {
      const addr = server.address();
      return addr && typeof addr === "object" ? addr.port : port;
    };

    try {
      if (method === "GET" && path === "/health") {
        return sendJson(res, 200, healthPayload());
      }

      // Legacy unversioned login. Answer before the bearer check so a
      // version skew surfaces as SIDECAR_VERSION_MISMATCH, not HTTP 401.
      if (method === "POST" && path === "/login_server") {
        return sendJson(res, 426, versionMismatchBody("/login_server"));
      }

      assertLocalhostHost(req, { port: listenPort() });
      assertSidecarAuthorized(req, sidecarToken);
      if (peerCheckEnabled(peerCheck)) {
        assertLocalCaller(req, allowPids ? { allowPids } : {});
      }
      assertJsonContentType(req);

      if (method === "GET" && path === "/v1/sessions") {
        return sendJson(res, 200, listSessions());
      }

      if (method === "GET" && path === "/v1/own_passport") {
        try {
          const passport = await resolveOwnPassport();
          return sendJson(res, 200, passport);
        } catch (err) {
          return sendJson(res, 503, {
            ok: false,
            error: err?.message || String(err),
          });
        }
      }

      if (method === "POST" && path === "/v1/ensure_session") {
        const body = await readJsonBody(req);
        // Body may name baseUrl only within the owner allowlist; never accept
        // credentialsPath from callers (resolved from the profile home).
        const baseUrl = assertAllowedApiBaseUrl(body.baseUrl || defaultBaseUrl());
        const result = await ensureSession({
          baseUrl,
          force: !!body.force,
          credentialsPath: null,
        });
        return sendJson(res, 200, result);
      }

      if (method === "POST" && path === "/v1/request") {
        const body = await readJsonBody(req);
        const baseUrl = assertAllowedApiBaseUrl(body.baseUrl || defaultBaseUrl());
        const apiPath = String(body.path || "");
        if (!body.method || !apiPath.startsWith("/")) {
          return sendJson(res, 400, {
            ok: false,
            error: "method and an absolute path (e.g. /api/me/identity) are required",
          });
        }
        const timeoutMs =
          Number(body.timeoutMs) > 0 ? Number(body.timeoutMs) : null;
        let probeSpec = null;
        try {
          probeSpec = normalizeProbe(body.probe);
        } catch (err) {
          return sendJson(res, 400, { ok: false, error: err?.message || "bad probe" });
        }
        const mainKey = probeCacheKey({
          baseUrl,
          method: body.method,
          path: apiPath,
          body: body.body ?? null,
        });
        const result = await resolveWithProbe({
          probe: probeSpec,
          mainKey,
          cache: probeCache,
          runProbe: () =>
            apiRequest({
              method: probeSpec.method,
              path: probeSpec.path,
              body: probeSpec.body,
              baseUrl,
              timeoutMs,
            }),
          runMain: () =>
            apiRequest({
              method: String(body.method),
              path: apiPath,
              body: body.body ?? null,
              baseUrl,
              timeoutMs,
            }),
        });
        return sendJson(res, 200, result);
      }

      if (method === "POST" && path === "/v1/logout") {
        const body = await readJsonBody(req);
        const baseUrl = assertAllowedApiBaseUrl(body.baseUrl || defaultBaseUrl());
        const result = await logout({ baseUrl });
        return sendJson(res, result.ok ? 200 : 502, result);
      }

      if (method === "POST" && path === "/v1/validate_jwt") {
        const body = await readJsonBody(req);
        const result = await validateInboundJwt(body.token || "", {
          audience: body.audience,
          issuer: body.issuer,
        });
        return sendJson(res, result.valid ? 200 : 401, result);
      }

      if (method === "POST" && path === "/v1/login_server") {
        const body = await readJsonBody(req);
        // Peer P2P login still needs an explicit apiEndpoint; never take
        // credentialsPath from the request body.
        const result = await loginServerToPeer({
          apiEndpoint: body.apiEndpoint || body.peerUrl || null,
          credentialsPath: null,
        });
        return sendJson(res, 200, result);
      }

      if (method === "POST" && path === "/v1/authenticate_webhook") {
        const body = await readJsonBody(req);
        const auth = await getAuthServices();
        const client = await getClientClient();
        let publicKey = (body.publicKey || "").trim();
        let signerId = null;
        let signerResolution = null;
        if (body.headers) {
          signerResolution = extractWebhookSignerKey(
            body.headers,
            client.getStateManager()
          );
          if (!publicKey) {
            publicKey = signerResolution?.key?.trim() || "";
          }
          signerId =
            signerResolution?.implicitAccount ||
            signerResolution?.implicit_account ||
            null;
        }
        if (!publicKey) {
          return sendJson(res, 401, {
            isValid: false,
            error: { code: "MISSING_SIGNER_KEY", message: "Webhook signer public key missing" },
          });
        }
        const authResult = await auth.authenticate_webhook(
          body.payload || "",
          body.signature || "",
          body.timestamp || "",
          publicKey
        );
        let sessionId = null;
        let sessionKnown = false;
        if (authResult.isValid) {
          sessionId = extractWebhookSessionId({
            headers: body.headers || {},
            rawPayload: body.payload || "",
          });
          if (sessionId) {
            try {
              sessionKnown = await client.getSessionManager().hasSession(sessionId);
            } catch {
              sessionKnown = false;
            }
          }
        }
        return sendJson(res, authResult.isValid ? 200 : 401, {
          ...authResult,
          sessionId,
          sessionKnown,
          signerId: authResult.isValid ? signerId : null,
          signer_id: authResult.isValid ? signerId : null,
        });
      }

      if (method === "GET" && path === "/api/login/timestamp") {
        // rodit-auth-be 11.0.0+: the challenge must carry a single-use
        // nonce issued by createLoginTimestampChallenge — POST /api/login
        // rejects no-nonce bodies (400 LOGIN_NONCE_REQUIRED).
        const challenge = await createLoginTimestampChallenge();
        return sendJson(res, 200, challenge);
      }

      if (method === "POST" && path === "/api/login") {
        const body = await readJsonBody(req);
        // rodit-auth-be 11.0.0 makes the login nonce compulsory: bodies
        // without the challenge-issued nonce are rejected 400
        // LOGIN_NONCE_REQUIRED. Gate early so a stale challenge fails
        // deterministically even before RoditClient init; the SDK still
        // performs the authoritative single-use consumption.
        if (!body || typeof body.nonce !== "string" || !body.nonce.trim()) {
          return sendJson(res, 400, {
            ok: false,
            error: "LOGIN_NONCE_REQUIRED",
            message:
              "body must include the nonce issued by GET /api/login/timestamp",
          });
        }
        const client = await getServerClient();
        const expressReq = Object.assign(req, {
          body,
          ip: req.socket?.remoteAddress || "",
        });
        await client.login_client(expressReq, wrapExpressLikeResponse(res, sendJson));
        return;
      }

      if (method === "POST" && path === "/v1/hash_file") {
        const body = await readJsonBody(req);
        if (!body.path) {
          return sendJson(res, 400, { ok: false, error: "path required" });
        }
        const result = await hashFile(body.path, { mode: body.mode || "raw" });
        return sendJson(res, 200, result);
      }

      if (method === "POST" && path === "/v1/fetch_timestamp") {
        const body = await readJsonBody(req);
        const baseUrl = assertAllowedApiBaseUrl(body.baseUrl || defaultBaseUrl());
        const result = await fetchTimestamp({
          hash: body.hash || null,
          baseUrl,
          credentialsPath: null,
        });
        return sendJson(res, 200, result);
      }

      if (method === "POST" && path === "/v1/sign_file") {
        const body = await readJsonBody(req);
        if (!body.addressee) {
          return sendJson(res, 400, { ok: false, error: "addressee required" });
        }
        const baseUrl = assertAllowedApiBaseUrl(body.baseUrl || defaultBaseUrl());
        const claimType = body.claimType || body.claim || null;
        const result = await signFile({
          path: body.path || null,
          hash: body.hash || null,
          mode: body.mode || null,
          addressee: body.addressee,
          baseUrl,
          credentialsPath: null,
          allowLegacy: body.allowLegacy ? true : null,
          filename: body.filename || null,
          mediaType: body.mediaType || null,
          useSignHash: body.useSignHash === true,
          claimType: typeof claimType === "string" ? claimType : null,
          claimStatement: body.claimStatement || null,
          claim:
            claimType && typeof claimType === "object" ? claimType : undefined,
        });
        return sendJson(res, 200, result);
      }

      if (method === "POST" && path === "/v1/witness_hash") {
        const body = await readJsonBody(req);
        if (!body.addressee) {
          return sendJson(res, 400, { ok: false, error: "addressee required" });
        }
        if (!body.path && !body.hash) {
          return sendJson(res, 400, { ok: false, error: "path or hash required" });
        }
        const baseUrl = assertAllowedApiBaseUrl(body.baseUrl || defaultBaseUrl());
        const result = await witnessFile({
          path: body.path || null,
          hash: body.hash || null,
          mode: body.mode || null,
          addressee: body.addressee,
          baseUrl,
          credentialsPath: null,
          allowLegacy: body.allowLegacy ? true : null,
          filename: body.filename || null,
          mediaType: body.mediaType || null,
          claimStatement: body.claimStatement || null,
        });
        return sendJson(res, 200, result);
      }

      if (method === "POST" && path === "/v1/verify_file") {
        const body = await readJsonBody(req);
        const pkg = body.package || body.sig;
        if (!pkg) {
          return sendJson(res, 400, { ok: false, error: "package or sig required" });
        }
        if (!body.path && !body.hash) {
          return sendJson(res, 400, { ok: false, error: "path and/or hash required" });
        }
        const baseUrl =
          body.baseUrl || body.base
            ? assertAllowedApiBaseUrl(body.baseUrl || body.base)
            : undefined;
        const report = await verifyFile({
          path: body.path || null,
          hash: body.hash || null,
          sig: pkg,
          apiPublicKey: body.apiPublicKey || null,
          expectedAddressee: body.expectedAddressee || body.expected || null,
          baseUrl,
          skipHmacApi: body.skipHmacApi === true,
        });
        return sendJson(res, report.verified ? 200 : 400, report);
      }

      if (method === "POST" && path === "/v1/send_webhook") {
        const body = await readJsonBody(req);
        const client = await getClientClient();
        const peerBase = String(body.peerBaseUrl || "").replace(/\/+$/, "");
        if (!peerBase) {
          return sendJson(res, 400, { ok: false, error: "peerBaseUrl required" });
        }
        const hookPath = String(body.hookPath || "hooks/wake").replace(/^\/+/, "");
        const endpoint = `/${hookPath}`;
        const peerReq = {
          user: {
            rodit_webhookurl: peerBase.replace(/^https?:\/\//i, ""),
          },
        };
        const payload = body.payload || {
          event: body.text || "wake",
          data: { mode: "now", ...(body.data || {}) },
        };
        const sendOptions = body.sessionRoditId
          ? { sessionRoditId: body.sessionRoditId }
          : {};
        const sdkResult =
          endpoint === "/hooks/wake"
            ? await client.sendWakeHook(payload, peerReq, sendOptions)
            : await client.sendWebhookToEndpoint(payload, endpoint, peerReq, sendOptions);
        const ok = sdkResult?.isValid === true;
        // Distinguishable outcomes: a peer that ANSWERED with a non-2xx status
        // (SDK WEBHOOK_PEER_HTTP_ERROR → error.peerStatus) mirrors its real
        // status; only transport failures (DNS / refused / timeout / TLS —
        // error.causeCode) stay 502. Blanket 502 for both hid which side broke.
        const peerStatus = sdkResult?.error?.peerStatus;
        const status = ok ? 200 : peerStatus || 502;
        return sendJson(res, status, {
          ok,
          url: `${peerBase}${endpoint}`,
          response: sdkResult,
        });
      }

      return sendJson(res, 404, { error: "not found", path });
    } catch (err) {
      const message = err?.message || String(err);
      const status =
        err?.status ||
        (err?.code === "PAYLOAD_TOO_LARGE"
          ? 413
          : err?.code === "UNAUTHORIZED"
            ? 401
            : err?.code === "UNSUPPORTED_MEDIA_TYPE"
              ? 415
              : err?.code === "BAD_HOST" || err?.code === "BASE_URL_NOT_ALLOWED"
                ? 400
                : 500);
      if (!res.headersSent) {
        sendJson(res, status, { ok: false, error: message, code: err?.code || undefined });
      }
    }
  });

  return {
    server,
    host,
    port,
    token: sidecarToken,
    peerCheck: peerCheckEnabled(peerCheck),
    listen({ retries = 5, delayMs = 200 } = {}) {
      return listenHttpServer(server, { host, port, retries, delayMs });
    },
    listenUnix({ socketPath, retries = 5, delayMs = 200 } = {}) {
      return listenUnixServer(server, { socketPath, retries, delayMs });
    },
    close() {
      return new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

/**
 * Bind with a short retry. EADDRINUSE from an orphan on :9910 used to
 * die mid-turn as a generic listen error.
 */
export function listenHttpServer(server, { host, port, retries = 5, delayMs = 200 } = {}) {
  const once = () =>
    new Promise((resolve, reject) => {
      const onError = (err) => {
        server.off("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        server.off("error", onError);
        const addr = server.address();
        const actualPort = addr && typeof addr === "object" ? addr.port : port;
        resolve({ host, port: actualPort });
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(port, host);
    });

  const attempts = Math.max(1, Number(retries) || 1);
  const pause = Math.max(0, Number(delayMs) || 0);
  return (async () => {
    let last;
    for (let i = 1; i <= attempts; i++) {
      try {
        return await once();
      } catch (err) {
        last = err;
        if (err?.code !== "EADDRINUSE" || i === attempts) break;
        await new Promise((resolve) => setTimeout(resolve, pause));
      }
    }
    if (last?.code === "EADDRINUSE") {
      const wrapped = new Error(
        `EADDRINUSE: ${host}:${port} is already bound. An orphan process may still hold the port. Stop it or set IDENTYCLAW_AUTH_PORT.`
      );
      wrapped.code = "EADDRINUSE";
      wrapped.cause = last;
      throw wrapped;
    }
    throw last;
  })();
}

export function listenUnixServer(server, { socketPath, retries = 5, delayMs = 200 } = {}) {
  const target = socketPath || sidecarSocketPath({ home: appDir(), port: DEFAULT_PORT });
  const once = () =>
    new Promise((resolve, reject) => {
      const onError = (err) => {
        server.off("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        server.off("error", onError);
        try {
          fs.chmodSync(target, 0o600);
        } catch {
          /* best-effort */
        }
        resolve({ socketPath: target });
      };
      server.once("error", onError);
      server.once("listening", onListening);
      fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
      try {
        fs.unlinkSync(target);
      } catch (err) {
        if (err?.code !== "ENOENT") throw err;
      }
      server.listen(target);
    });

  const attempts = Math.max(1, Number(retries) || 1);
  const pause = Math.max(0, Number(delayMs) || 0);
  return (async () => {
    let last;
    for (let i = 1; i <= attempts; i++) {
      try {
        return await once();
      } catch (err) {
        last = err;
        if (err?.code !== "EADDRINUSE" || i === attempts) break;
        await new Promise((resolve) => setTimeout(resolve, pause));
      }
    }
    throw last;
  })();
}

export async function main(argv = process.argv.slice(2)) {
  const host = DEFAULT_HOST;
  let port = DEFAULT_PORT;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--port" && argv[i + 1]) port = Number(argv[++i]);
    if (argv[i] === "--host" && argv[i + 1]) {
      /* localhost only — ignore widen attempts */
      i++;
    }
  }
  const socketPath = sidecarSocketPath({ home: appDir(), port });
  const unixSvc = createAuthServer({ host, port, peerCheck: true });
  const tcpSvc = createAuthServer({ host, port, peerCheck: true });
  const unixAddr = await unixSvc.listenUnix({ socketPath });
  const addr = await tcpSvc.listen();
  console.error(
    JSON.stringify({
      ok: true,
      listening: `http://${addr.host}:${addr.port}`,
      socket: unixAddr.socketPath,
      note: "localhost-only IdentyClaw auth sidecar",
    })
  );
  return { unixSvc, tcpSvc, close: async () => {
    await unixSvc.close();
    await tcpSvc.close();
  } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(
      JSON.stringify({
        ok: false,
        code: err?.code || undefined,
        error: err?.message || String(err),
      })
    );
    process.exit(1);
  });
}
