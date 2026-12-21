import { describe, it, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const HOME = "https://home.example.test";
const GATE = "https://gate.example.test";

const envKeys = ["IDENTYCLAW_SECRETS_DIR", "IDENTYCLAW_BASE_URL", "IDENTYCLAW_ALLOWED_BASE_URLS"];
const savedEnv = {};
let tmp;
let paths;
let session;
let rodit;
let createAuthServer;

function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function testClient() {
  const { RoditClient } = require("@rodit/rodit-auth-be");
  const client = new RoditClient({ testMode: true });
  client.initialized = true;
  client.roditMetadata = {};
  client.apiendpoint = HOME;
  return client;
}

before(async () => {
  for (const k of envKeys) savedEnv[k] = process.env[k];
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "idc-sdk-"));
  process.env.IDENTYCLAW_SECRETS_DIR = tmp;
  process.env.IDENTYCLAW_BASE_URL = HOME;
  process.env.IDENTYCLAW_ALLOWED_BASE_URLS = GATE;
  paths = await import("../src/lib/paths.mjs");
  session = await import("../src/lib/session.mjs");
  rodit = await import("../src/lib/rodit.mjs");
  ({ createAuthServer } = await import("../src/server.mjs"));
});

after(() => {
  for (const k of envKeys) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  rodit.resetRoditClientsForTests();
});

describe("hostTokenStore", () => {
  beforeEach(() => paths.clearJwt(GATE));

  it("keeps tokenId/accountid when a renewal replaces the JWT", () => {
    paths.saveJwt("old.jwt", GATE, { tokenId: "tok", accountid: "acct" });
    paths.hostTokenStore.set(GATE, "new.jwt");
    assert.equal(paths.hostTokenStore.get(GATE), "new.jwt");
    const meta = paths.loadSessionsMeta()[GATE];
    assert.equal(meta.tokenId, "tok");
    assert.equal(meta.accountid, "acct");
    assert.equal(meta.jwt_length, "new.jwt".length);
  });

  it("clears the entry on null", () => {
    paths.saveJwt("old.jwt", GATE, { tokenId: "tok" });
    paths.hostTokenStore.set(GATE, null);
    assert.equal(paths.hostTokenStore.get(GATE), null);
    assert.equal(paths.loadSessionsMeta()[GATE], undefined);
  });
});

describe("apiRequest on RoditClient", () => {
  let prevFetch;
  let client;

  beforeEach(() => {
    prevFetch = globalThis.fetch;
    client = testClient();
    rodit.setClientClientForTests(client);
    paths.saveJwt("cached.jwt", GATE, { tokenId: "tok" });
  });

  afterEach(() => {
    globalThis.fetch = prevFetch;
    paths.clearJwt(GATE);
  });

  it("keeps status and text bodies, persists New-Token to the jwt cache", async () => {
    let auth;
    globalThis.fetch = async (_url, opts) => {
      auth = opts.headers.Authorization;
      return new Response("# doc\n", {
        status: 201,
        headers: { "content-type": "text/markdown", "New-Token": "renewed.jwt" },
      });
    };
    const out = await session.apiRequest({ method: "GET", path: "/doc.md", baseUrl: GATE });
    assert.equal(auth, "Bearer cached.jwt");
    assert.deepEqual(out, { ok: true, status: 201, baseUrl: GATE, path: "/doc.md", body: "# doc\n" });
    assert.equal(paths.loadJwt(GATE), "renewed.jwt");
    assert.equal(paths.loadSessionsMeta()[GATE].tokenId, "tok");
  });

  it("returns API errors as results and sends {} on body-less POST", async () => {
    let sentBody;
    globalThis.fetch = async (_url, opts) => {
      sentBody = opts.body;
      return jsonResponse(409, { error: { code: "CAS_CONFLICT" } });
    };
    const out = await session.apiRequest({ method: "post", path: "/v1/x", baseUrl: GATE });
    assert.equal(sentBody, "{}");
    assert.equal(out.ok, false);
    assert.equal(out.status, 409);
    assert.equal(out.body.error.code, "CAS_CONFLICT");
  });

  it("re-logs into the requested gate on 401 and retries", async () => {
    const logins = [];
    client.login_server = async ({ apiEndpoint }) => {
      logins.push(apiEndpoint);
      await client._saveToken(apiEndpoint, "fresh.jwt");
      return { jwt_token: "fresh.jwt" };
    };
    globalThis.fetch = async (url, opts) =>
      url.endsWith("/api/refresh") || opts.headers.Authorization !== "Bearer fresh.jwt"
        ? jsonResponse(401, {})
        : jsonResponse(200, { sha: "abc" });
    const out = await session.apiRequest({ path: "/v1/tip", baseUrl: GATE });
    assert.equal(out.status, 200);
    assert.deepEqual(logins, [GATE]);
    assert.equal(paths.loadJwt(GATE), "fresh.jwt");
  });

  it("re-logs once on 403 INVALID_TOKEN and retries", async () => {
    const logins = [];
    client.refreshToken = async ({ baseUrl, preferLogin }) => {
      logins.push({ baseUrl, preferLogin });
      await client._saveToken(baseUrl, "fresh.jwt");
      return "fresh.jwt";
    };
    globalThis.fetch = async (_url, opts) =>
      opts.headers.Authorization !== "Bearer fresh.jwt"
        ? jsonResponse(403, { error: { code: "INVALID_TOKEN", message: "signature verification failed" } })
        : jsonResponse(200, { sha: "abc" });
    const out = await session.apiRequest({ path: "/v1/tip", baseUrl: GATE });
    assert.equal(out.status, 200);
    assert.deepEqual(logins, [{ baseUrl: GATE, preferLogin: true }]);
  });

  it("does not remint on 403 NOT_OWNER", async () => {
    let refreshes = 0;
    client.refreshToken = async () => {
      refreshes += 1;
      return "fresh.jwt";
    };
    globalThis.fetch = async () =>
      jsonResponse(403, { error: { code: "NOT_OWNER" } });
    const out = await session.apiRequest({ path: "/v1/work/x", method: "PATCH", baseUrl: GATE });
    assert.equal(out.status, 403);
    assert.equal(out.body.error.code, "NOT_OWNER");
    assert.equal(refreshes, 0);
  });

  it("rejects non-allowlisted bases before any network call", async () => {
    globalThis.fetch = async () => {
      throw new Error("network must not be used");
    };
    await assert.rejects(
      session.apiRequest({ path: "/v1/tip", baseUrl: "https://evil.example" }),
      /not allowed/
    );
  });
});

describe("sidecar POST /v1/request", () => {
  let svc;
  let port;
  let prevFetch;

  beforeEach(async () => {
    prevFetch = globalThis.fetch;
    rodit.setClientClientForTests(testClient());
    paths.saveJwt("cached.jwt", GATE, { tokenId: "tok" });
    svc = createAuthServer({ host: "127.0.0.1", port: 0, token: "test-token" });
    await new Promise((resolve, reject) => {
      svc.server.listen(0, "127.0.0.1", resolve);
      svc.server.once("error", reject);
    });
    port = svc.server.address().port;
  });

  afterEach(async () => {
    await new Promise((resolve) => svc.server.close(resolve));
    paths.clearJwt(GATE);
  });

  const call = (body, token = "test-token") =>
    prevFetch(`http://127.0.0.1:${port}/v1/request`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify(body),
    });

  it("requires the sidecar bearer", async () => {
    const res = await call({ method: "GET", path: "/v1/tip", baseUrl: GATE }, "wrong");
    assert.equal(res.status, 401);
  });

  it("rejects non-allowlisted baseUrl", async () => {
    const res = await call({ method: "GET", path: "/v1/tip", baseUrl: "https://evil.example" });
    assert.equal(res.status, 400);
  });

  it("rejects relative paths", async () => {
    const res = await call({ method: "GET", path: "v1/tip", baseUrl: GATE });
    assert.equal(res.status, 400);
  });

  it("change-gates a probed call: stable probe replays the cached result", async () => {
    const seen = [];
    globalThis.fetch = async (url, opts) => {
      seen.push(url);
      if (url === `${GATE}/v1/tip`) return jsonResponse(200, { sha: "same" });
      return jsonResponse(200, { events: ["e1"] });
    };
    try {
      const body = { method: "GET", path: "/v1/feed", baseUrl: GATE, probe: "/v1/tip" };
      const first = await call(body);
      assert.equal(first.status, 200);
      const firstJson = await first.json();
      assert.equal(firstJson.unchanged, false);
      assert.deepEqual(seen, [`${GATE}/v1/tip`, `${GATE}/v1/feed`]);

      seen.length = 0;
      const second = await call(body);
      const secondJson = await second.json();
      assert.equal(secondJson.unchanged, true, "cached replay on stable probe");
      assert.deepEqual(secondJson.body, { events: ["e1"] });
      assert.deepEqual(seen, [`${GATE}/v1/tip`], "feed not re-fetched");
    } finally {
      globalThis.fetch = prevFetch;
    }
  });

  it("proxies the host API call on the session client", async () => {
    globalThis.fetch = async (url, opts) => {
      assert.equal(url, `${GATE}/v1/tip`);
      assert.equal(opts.headers.Authorization, "Bearer cached.jwt");
      return jsonResponse(200, { sha: "abc" });
    };
    try {
      const res = await call({ method: "GET", path: "/v1/tip", baseUrl: GATE });
      assert.equal(res.status, 200);
      assert.deepEqual(await res.json(), {
        ok: true,
        status: 200,
        baseUrl: GATE,
        path: "/v1/tip",
        body: { sha: "abc" },
        unchanged: false,
      });
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});
