import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import {
  FILESIGN_PROFILE,
  hashFile,
  buildEnvelope,
  signEnvelope,
  verifyPackage,
  verifyApiChallenge,
  apiChallengeMessage,
  normalizeMode,
  validateSha256Hex,
} from "../src/lib/file-sign.mjs";
import { canonicalize, parseCanonicalJson } from "../src/lib/jcs.mjs";

const require = createRequire(import.meta.url);
const nacl = require("tweetnacl");

function tmpFile(name, contents, encoding = "utf8") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "filesign-"));
  const p = path.join(dir, name);
  fs.writeFileSync(p, contents, encoding);
  return p;
}

describe("jcs", () => {
  it("sorts object keys", () => {
    assert.equal(canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
  });

  it("rejects non-canonical JSON text", () => {
    assert.throws(() => parseCanonicalJson('{ "a": 1 }'), /Non-canonical/);
  });

  it("accepts canonical JSON text", () => {
    assert.deepEqual(parseCanonicalJson('{"a":1}'), { a: 1 });
  });
});

describe("hashFile", () => {
  it("hashes binary/raw distinctly for CRLF vs LF", async () => {
    const lf = tmpFile("lf.txt", "hello\n");
    const crlf = tmpFile("crlf.txt", "hello\r\n");
    const a = await hashFile(lf, { mode: "raw" });
    const b = await hashFile(crlf, { mode: "raw" });
    assert.equal(a.hashAlg, "sha256");
    assert.notEqual(a.hash, b.hash);
  });

  it("hashes empty file", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "filesign-"));
    const p = path.join(dir, "empty.bin");
    fs.writeFileSync(p, Buffer.alloc(0));
    const r = await hashFile(p, { mode: "raw" });
    assert.equal(
      r.hash,
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
  });

  it("rejects non-canonical JSON under jcs mode", async () => {
    const p = tmpFile("bad.json", '{ "a": 1 }\n');
    await assert.rejects(() => hashFile(p, { mode: "jcs" }), /Non-canonical/);
  });

  it("hashes canonical JSON under jcs mode", async () => {
    const p = tmpFile("ok.json", '{"a":1}');
    const r = await hashFile(p, { mode: "jcs" });
    assert.equal(r.mode, "jcs");
    assert.match(r.hash, /^[0-9a-f]{64}$/);
  });

  it("rejects unknown mode", async () => {
    const p = tmpFile("x.bin", "x");
    await assert.rejects(() => hashFile(p, { mode: "nope" }), /Unknown mode/);
  });
});

describe("validateSha256Hex / normalizeMode", () => {
  it("requires lowercase hex64", () => {
    assert.throws(() => validateSha256Hex("AA"), /64 lowercase/);
    const h = "a".repeat(64);
    assert.equal(validateSha256Hex(h.toUpperCase()), h);
  });

  it("defaults mode to raw", () => {
    assert.equal(normalizeMode(undefined), "raw");
  });
});

describe("round-trip sign/verify with mock watermark", () => {
  it("signs full envelope and verifies; tamper rejects", () => {
    const kp = nacl.sign.keyPair();
    const hash = crypto.createHash("sha256").update("payload").digest("hex");
    const envelope = buildEnvelope({
      roditId: "abcdefghijkl",
      addressee: "COUNTERPARTY",
      timestamp: "2026-11-28T12:00:00.000Z",
      blockHash: "FakeNearBlockHashTip111111111111111111111",
      noncetsHex: "A".repeat(32),
      apiChallenge: undefined,
      hash,
      mode: "raw",
      soleControl: true,
    });
    assert.equal(envelope.profile, FILESIGN_PROFILE);

    const signed = signEnvelope(envelope, kp.secretKey);
    const file = tmpFile("payload.bin", "payload");

    const ok = verifyPackage({
      package: signed,
      path: file,
    });
    assert.equal(ok.verified, true);
    assert.equal(ok.who, "abcdefghijkl");
    assert.equal(ok.tip, envelope.blockHash);
    assert.match(ok.human, /PASS/);

    // Tamper file
    fs.writeFileSync(file, "payload!");
    const badFile = verifyPackage({ package: signed, path: file });
    assert.equal(badFile.verified, false);

    // Tamper roditId in envelope (re-sign not done → sig fails)
    const tampered = {
      ...signed,
      envelope: { ...signed.envelope, roditId: "zzzzzzzzzzzz" },
    };
    const badEnv = verifyPackage({
      package: tampered,
      hash,
    });
    assert.equal(badEnv.verified, false);

    // Unknown profile
    const badProfile = {
      ...signed,
      envelope: { ...signed.envelope, profile: "other.v1" },
    };
    // Must rebuild — profile change also breaks JCS bytes vs sig
    const badProf = verifyPackage({ package: badProfile, hash });
    assert.equal(badProf.verified, false);
  });

  it("user prehash path validates digest", () => {
    const kp = nacl.sign.keyPair();
    const hash = "b".repeat(64);
    const envelope = buildEnvelope({
      roditId: "abcdefghijkl",
      addressee: "MUNDO",
      timestamp: "2026-11-28T12:00:00.000Z",
      blockHash: "TipHash",
      noncetsHex: "B".repeat(32),
      hash,
      mode: "prehash",
    });
    const signed = signEnvelope(envelope, kp.secretKey);
    const ok = verifyPackage({ package: signed, hash });
    assert.equal(ok.verified, true);
    assert.equal(ok.mode, "prehash");
  });
});

describe("apiChallenge offline verify", () => {
  it("verifies apiChallenge over blockHash + LF + timestamp", () => {
    const apiKp = nacl.sign.keyPair();
    const blockHash = "NearTipBlockHashExample";
    const timestamp = "2026-11-28T12:00:00.000Z";
    const msg = new TextEncoder().encode(apiChallengeMessage(blockHash, timestamp));
    assert.equal(Buffer.from(msg).toString("utf8"), `${blockHash}\n${timestamp}`);
    const sig = nacl.sign.detached(msg, apiKp.secretKey);
    const apiChallenge = Buffer.from(sig)
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
    const apiPublicKey = Buffer.from(apiKp.publicKey)
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");

    const ch = verifyApiChallenge({
      apiChallenge,
      blockHash,
      timestamp,
      apiPublicKey,
    });
    assert.equal(ch.checked, true);
    assert.equal(ch.valid, true);

    const agentKp = nacl.sign.keyPair();
    const hash = crypto.createHash("sha256").update("x").digest("hex");
    const envelope = buildEnvelope({
      roditId: "abcdefghijkl",
      addressee: "PEER",
      timestamp,
      blockHash,
      noncetsHex: "C".repeat(32),
      apiChallenge,
      hash,
      mode: "raw",
    });
    const signed = signEnvelope(envelope, agentKp.secretKey);
    const report = verifyPackage({
      package: signed,
      hash,
      apiPublicKey,
    });
    assert.equal(report.verified, true);
    assert.equal(report.challengePath, "apiChallenge");
  });
});

describe("sign_file / fetch_timestamp invalidated-session recovery", () => {
  const HOME = "https://home.example.test";
  const GATE = "https://gate.example.test";
  const envKeys = [
    "IDENTYCLAW_SECRETS_DIR",
    "IDENTYCLAW_BASE_URL",
    "IDENTYCLAW_ALLOWED_BASE_URLS",
    "IDENTYCLAW_ACCOUNT_ID",
    "IDENTYCLAW_NEAR_PRIVATE_KEY",
    "NEAR_CREDENTIALS_FILE_PATH",
  ];
  const savedEnv = {};
  let tmp;
  let paths;
  let session;
  let rodit;
  let filesign;
  let client;
  let logins;
  let prevFetch;
  let origSignFile;
  let origFetchHolanonce;
  const requireLocal = createRequire(import.meta.url);
  const signPkg = requireLocal("@rodit/sign-file");

  function jsonResponse(status, body) {
    return new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
  }

  function stale401() {
    return new Error("GET /api/holanonce16ts -> HTTP 401 session_not_found");
  }

  before(async () => {
    for (const k of envKeys) savedEnv[k] = process.env[k];
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "idc-sf-"));
    process.env.IDENTYCLAW_SECRETS_DIR = tmp;
    process.env.IDENTYCLAW_BASE_URL = HOME;
    process.env.IDENTYCLAW_ALLOWED_BASE_URLS = GATE;
    // Env-based fake credentials — loadNearCredentials() accepts these.
    process.env.IDENTYCLAW_ACCOUNT_ID = "acct.test";
    process.env.IDENTYCLAW_NEAR_PRIVATE_KEY = "ed25519:test";
    delete process.env.NEAR_CREDENTIALS_FILE_PATH;
    paths = await import("../src/lib/paths.mjs");
    session = await import("../src/lib/session.mjs");
    rodit = await import("../src/lib/rodit.mjs");
    filesign = await import("../src/lib/file-sign.mjs");
  });

  after(() => {
    for (const k of envKeys) {
      if (savedEnv[k] === undefined) delete process.env[k];
      else process.env[k] = savedEnv[k];
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  beforeEach(() => {
    const { RoditClient } = requireLocal("@rodit/rodit-auth-be");
    client = new RoditClient({ testMode: true });
    client.initialized = true;
    client.roditMetadata = {};
    client.apiendpoint = HOME;
    rodit.setClientClientForTests(client);
    logins = [];
    client.login_server = async ({ apiEndpoint }) => {
      logins.push(apiEndpoint);
      await client._saveToken(apiEndpoint, "fresh.jwt");
      return { jwt_token: "fresh.jwt" };
    };
    client.getConfigOwnRodit = async () => ({ own_rodit: { token_id: "tok" } });
    prevFetch = globalThis.fetch;
    globalThis.fetch = async (url) =>
      String(url).endsWith("/api/me/identity")
        ? jsonResponse(200, { tokenId: "tok" })
        : jsonResponse(401, { error: { code: "UNEXPECTED_CALL", url: String(url) } });
    origSignFile = signPkg.signFile;
    origFetchHolanonce = signPkg.fetchHolanonce;
  });

  afterEach(() => {
    signPkg.signFile = origSignFile;
    signPkg.fetchHolanonce = origFetchHolanonce;
    globalThis.fetch = prevFetch;
    rodit.resetRoditClientsForTests();
    paths.clearJwt(GATE);
  });

  it("sign_file purges + remints + retries once on session_not_found", async () => {
    paths.saveJwt("stale.jwt", GATE, { tokenId: "tok" });
    let calls = 0;
    const seenJwts = [];
    signPkg.signFile = async (opts) => {
      calls += 1;
      seenJwts.push(opts.jwt);
      if (calls === 1) throw stale401();
      return { ok: true, package: { envelope: {} } };
    };
    const out = await filesign.signFile({
      hash: "a".repeat(64),
      addressee: "atelier:tip",
      baseUrl: GATE,
    });
    assert.equal(out.ok, true);
    assert.equal(calls, 2);
    assert.deepEqual(seenJwts, ["stale.jwt", "fresh.jwt"]);
    assert.deepEqual(logins, [GATE]);
    assert.equal(paths.loadJwt(GATE), "fresh.jwt");
  });

  it("sign_file does not purge or retry on non-auth errors", async () => {
    paths.saveJwt("stale.jwt", GATE, { tokenId: "tok" });
    let calls = 0;
    signPkg.signFile = async () => {
      calls += 1;
      throw new Error("HTTP 500 boom");
    };
    await assert.rejects(
      filesign.signFile({
        hash: "a".repeat(64),
        addressee: "atelier:tip",
        baseUrl: GATE,
      }),
      /HTTP 500/
    );
    assert.equal(calls, 1);
    assert.deepEqual(logins, []);
    assert.equal(paths.loadJwt(GATE), "stale.jwt");
  });

  it("ensure_session --force persists the fresh login token over a stale disk cache", async () => {
    paths.saveJwt("stale.jwt", GATE, { tokenId: "tok" });
    const meta = await session.ensureSession({ baseUrl: GATE, force: true });
    assert.equal(meta.ok, true);
    assert.equal(meta.reused, false);
    assert.deepEqual(logins, [GATE]);
    assert.equal(paths.loadJwt(GATE), "fresh.jwt");
  });

  it("fetch_timestamp purges + remints + retries once on invalidated session", async () => {
    paths.saveJwt("stale.jwt", GATE, { tokenId: "tok" });
    let calls = 0;
    const seenJwts = [];
    signPkg.fetchHolanonce = async (opts) => {
      calls += 1;
      seenJwts.push(opts.jwt);
      if (calls === 1) throw stale401();
      return { noncetsHex: "D".repeat(32), blockHash: "Tip" };
    };
    const out = await filesign.fetchTimestamp({ baseUrl: GATE });
    assert.equal(out.ok, true);
    assert.equal(out.source, "holanonce16ts");
    assert.equal(out.roditId, "tok");
    assert.equal(calls, 2);
    assert.deepEqual(seenJwts, ["stale.jwt", "fresh.jwt"]);
    assert.deepEqual(logins, [GATE]);
    assert.equal(paths.loadJwt(GATE), "fresh.jwt");
  });
});
