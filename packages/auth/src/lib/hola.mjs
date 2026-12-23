import { createRequire } from "node:module";
import {
  defaultBaseUrl,
  loadJwt,
  loadNearCredentials,
  loadHolaClient,
  loadSessionsMeta,
} from "./paths.mjs";
import { assertAllowedApiBaseUrl } from "./local-auth.mjs";
import { ensureSession, isInvalidatedSessionError, remintSession } from "./session.mjs";

const require = createRequire(import.meta.url);

export async function createHolaLine({
  recipient = "MUNDO",
  baseUrl = defaultBaseUrl(),
  credentialsPath = null,
} = {}) {
  baseUrl = assertAllowedApiBaseUrl(baseUrl);
  let jwt = loadJwt(baseUrl);
  if (!jwt) {
    await ensureSession({ baseUrl, force: true, credentialsPath });
    jwt = loadJwt(baseUrl);
  }

  const meta = loadSessionsMeta()[baseUrl] || {};
  let tokenId = meta.tokenId;
  if (!tokenId) {
    const s = await ensureSession({ baseUrl, force: true, credentialsPath });
    tokenId = s.tokenId;
    jwt = loadJwt(baseUrl);
  }
  if (!tokenId) {
    throw new Error(
      "tokenId unknown — ensure Passport is minted and ensure_session succeeds"
    );
  }

  const creds = loadNearCredentials(credentialsPath);
  const { createHola } = loadHolaClient();
  const mint = (token) =>
    createHola({
      baseUrl,
      jwt: token,
      nearPrivateKey: creds.nearPrivateKey,
      tokenId,
      recipient,
    });
  let result;
  try {
    result = await mint(jwt);
  } catch (err) {
    // A cached host JWT dies server-side when any second login rotates the
    // RODiT session (sidecar restart, parallel mint). Purge the stale cache,
    // cold-remint, retry once on the fresh token.
    if (!isInvalidatedSessionError(err)) {
      throw err;
    }
    await remintSession({ baseUrl });
    jwt = loadJwt(baseUrl);
    result = await mint(jwt);
  }

  return {
    ok: true,
    hola: result.hola,
    tokenId: result.tokenId,
    recipient: result.recipient,
    timestamp: result.timestamp,
  };
}

export async function verifyHolaLine({
  hola,
  expectedRecipient = "MUNDO",
  baseUrl = defaultBaseUrl(),
  includeProfile = false,
  report = false,
} = {}) {
  if (!hola || typeof hola !== "string") {
    throw new Error("hola string required");
  }
  baseUrl = assertAllowedApiBaseUrl(baseUrl);

  const {
    verifyHola,
    buildHolaReport,
  } = require("@rodit/verify-hola");

  if (report) {
    const body = await buildHolaReport(hola, {
      baseUrl,
      expectedRecipient,
      includeProfile: includeProfile || true,
    });
    return {
      ok: body.verified === true,
      status: body.verified ? 200 : 400,
      verified: body.verified === true,
      body,
    };
  }

  try {
    const body = await verifyHola(hola, {
      baseUrl,
      expectedRecipient,
      includeProfile,
    });
    return {
      ok: body.verified === true,
      status: body.verified ? 200 : 400,
      verified: body.verified === true,
      body,
    };
  } catch (err) {
    return {
      ok: false,
      status: 400,
      verified: false,
      body: { verified: false, error: err?.message || String(err) },
    };
  }
}
