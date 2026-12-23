/**
 * Hermes glue for file-sign: Passport session → @rodit/sign-file /
 * @rodit/verify-signature.
 */
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import {
  applyPluginNearRpcEnv,
  defaultBaseUrl,
  loadJwt,
  loadNearCredentials,
  loadSessionsMeta,
} from "./paths.mjs";
import { assertAllowedApiBaseUrl } from "./local-auth.mjs";
import { ensureSession, isInvalidatedSessionError, remintSession } from "./session.mjs";

const require = createRequire(import.meta.url);
const signPkg = require("@rodit/sign-file");
const verifyPkg = require("@rodit/verify-signature");

/** Published package exports only "."; load RPC helper via filesystem beside main. */
function loadVerifyRpc() {
  const reportPath = require.resolve("@rodit/verify-signature");
  return require(join(dirname(reportPath), "verify-rpc.js"));
}

export const FILESIGN_PROFILE = signPkg.FILESIGN_PROFILE;
export const HASH_ALG = signPkg.HASH_ALG;
export const MODES = signPkg.MODES;
export const CLAIM_TYPES = signPkg.CLAIM_TYPES;

export const canonicalize = signPkg.canonicalize;
export const parseCanonicalJson = signPkg.parseCanonicalJson;
export const normalizeMode = signPkg.normalizeMode;
export const normalizeClaim = signPkg.normalizeClaim;
export const effectiveClaimType = signPkg.effectiveClaimType;
export const validateSha256Hex = signPkg.validateSha256Hex;
export const buildEnvelope = signPkg.buildEnvelope;
export const envelopeSigningBytes = signPkg.envelopeSigningBytes;
export const signEnvelope = signPkg.signEnvelope;
export const apiChallengeMessage = signPkg.apiChallengeMessage;
export const apiHashChallengeMessage = signPkg.apiHashChallengeMessage;
export const hashFile = signPkg.hashFile;
export const fetchSignHash = signPkg.fetchSignHash;

export const verifyPackage = verifyPkg.verifyPackage;
export const verifyApiChallenge = verifyPkg.verifyApiChallenge;
export const formatHumanReport = verifyPkg.formatHumanReport;
export const fetchApiPubkey = verifyPkg.fetchApiPubkey;
export const checkHmacIssuance = verifyPkg.checkHmacIssuance;

function resolveRoditId({ baseUrl }) {
  const meta = loadSessionsMeta()[baseUrl] || {};
  return meta.tokenId || null;
}

async function ensureJwtAndRoditId({ baseUrl, credentialsPath }) {
  let jwt = loadJwt(baseUrl);
  let roditId = resolveRoditId({ baseUrl });
  if (!jwt || !roditId) {
    const s = await ensureSession({ baseUrl, force: true, credentialsPath });
    jwt = loadJwt(baseUrl);
    roditId = s.tokenId || resolveRoditId({ baseUrl });
  }
  if (!jwt) {
    throw new Error("No host JWT — ensure_session failed");
  }
  if (!roditId) {
    throw new Error(
      "tokenId unknown — ensure Passport is minted and ensure_session succeeds"
    );
  }
  return { jwt, roditId };
}

/** Fetch holanonce after ensuring a Hermes-cached host JWT. */
export async function fetchHolanonce({
  baseUrl = defaultBaseUrl(),
  credentialsPath = null,
} = {}) {
  const { jwt } = await ensureJwtAndRoditId({ baseUrl, credentialsPath });
  return signPkg.fetchHolanonce({ baseUrl, jwt });
}

/**
 * Procure API timestamp / watermark material.
 *
 * - No hash → GET /api/holanonce16ts (quorum timestamp + nonce; optional tip/apiChallenge)
 * - With hash → POST /api/filesign/sign-hash (same + optional apiHashChallenge for WITNESS)
 *
 * Does not agent-sign; use signFile / witnessFile for a detached package.
 *
 * The cached host JWT can be invalidated server-side at any time — any second
 * login for the same RODiT (sidecar restart, parallel mint) rotates the
 * session, and the API then answers 401 INVALIDATED_TOKEN / session_not_found.
 * Retry once with a forced fresh ensure_session instead of failing the mint.
 */
export async function fetchTimestamp({
  hash = null,
  baseUrl = defaultBaseUrl(),
  credentialsPath = null,
} = {}) {
  const { jwt, roditId } = await ensureJwtAndRoditId({
    baseUrl,
    credentialsPath,
  });
  const fetchWatermark = (token) =>
    hash
      ? signPkg.fetchSignHash({
          baseUrl,
          jwt: token,
          hash: validateSha256Hex(hash),
        })
      : signPkg.fetchHolanonce({ baseUrl, jwt: token });
  let watermark;
  try {
    watermark = await fetchWatermark(jwt);
  } catch (err) {
    if (!isInvalidatedSessionError(err)) {
      throw err;
    }
    // Purge the stale cache, cold-remint, retry once on the fresh token.
    await remintSession({ baseUrl });
    const fresh = await ensureJwtAndRoditId({ baseUrl, credentialsPath });
    watermark = await fetchWatermark(fresh.jwt);
  }
  if (hash) {
    const digest = validateSha256Hex(hash);
    return {
      ok: true,
      source: "sign-hash",
      roditId,
      hash: digest,
      watermark,
    };
  }
  return {
    ok: true,
    source: "holanonce16ts",
    roditId,
    watermark,
  };
}

/**
 * High-level sign with Hermes credentials + session cache.
 * Pass claim:{type:'witness'} or useSignHash:true to mint via POST /api/filesign/sign-hash.
 */
export async function signFile({
  path: filePath = null,
  hash: userHash = null,
  mode = null,
  addressee,
  baseUrl = defaultBaseUrl(),
  credentialsPath = null,
  filename = null,
  mediaType = null,
  soleControl = true,
  allowLegacy = null,
  useSignHash = false,
  claim = null,
  claimType = null,
  claimStatement = null,
} = {}) {
  const attempt = async () => {
    const { jwt, roditId } = await ensureJwtAndRoditId({
      baseUrl,
      credentialsPath,
    });
    const creds = loadNearCredentials(credentialsPath);
    let claimObj = claim;
    if (!claimObj && claimType) {
      claimObj = { type: String(claimType).trim().toLowerCase() };
      if (claimStatement) claimObj.statement = String(claimStatement);
    }
    return signPkg.signFile({
      path: filePath,
      hash: userHash,
      mode,
      addressee,
      nearPrivateKey: creds.nearPrivateKey,
      roditId,
      jwt,
      baseUrl,
      filename,
      mediaType,
      soleControl,
      allowLegacy,
      useSignHash: !!useSignHash,
      claim: claimObj,
    });
  };
  try {
    return await attempt();
  } catch (err) {
    // The watermark fetch inside sign-file runs against a cached host JWT
    // that can die server-side at any time (session_not_found /
    // INVALIDATED_TOKEN after a gate rotation). Purge the stale cache,
    // cold-remint, retry exactly once — same invocation.
    if (!isInvalidatedSessionError(err)) {
      throw err;
    }
    await remintSession({ baseUrl });
    return attempt();
  }
}

/**
 * WITNESS package: POST /api/filesign/sign-hash then local Ed25519 over the envelope.
 */
export async function witnessFile(opts = {}) {
  const claim = opts.claim || {
    type: "witness",
    ...(opts.claimStatement
      ? { statement: String(opts.claimStatement) }
      : {}),
  };
  if (String(claim.type || "").toLowerCase() !== "witness") {
    throw new Error("witnessFile requires claim.type=witness");
  }
  return signFile({
    ...opts,
    claim,
    useSignHash: true,
  });
}

/**
 * Verify via @rodit/verify-signature (optional NEAR --rpc binding).
 */
export async function verifyFile({
  path: filePath = null,
  hash: userHash = null,
  sig,
  apiPublicKey = null,
  expectedAddressee = null,
  baseUrl = defaultBaseUrl(),
  skipHmacApi = false,
  useRpc = false,
  skipTipCheck = false,
  nearRpcUrl = null,
  nearContractId = null,
} = {}) {
  baseUrl = assertAllowedApiBaseUrl(baseUrl);
  const opts = {
    path: filePath,
    hash: userHash,
    sig,
    apiPublicKey,
    expectedAddressee,
    baseUrl,
    skipHmacApi,
  };

  if (useRpc) {
    applyPluginNearRpcEnv();
    const { verifyFileViaRpc } = loadVerifyRpc();
    return verifyFileViaRpc({
      ...opts,
      skipTipCheck,
      nearRpcUrl: nearRpcUrl || process.env.NEAR_RPC_URL,
      nearContractId:
        nearContractId ||
        process.env.NEAR_CONTRACT_ID ||
        process.env.IDENTYCLAW_NEAR_CONTRACT_ID,
    });
  }

  return verifyPkg.verifyFile(opts);
}
