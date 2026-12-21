import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import {
  assertLocalCaller,
  callerAllowed,
  unixPeerCred,
} from "../src/lib/peer-cred.mjs";
import { createAuthServer } from "../src/server.mjs";

function unixRequest(socketPath, { method = "GET", urlPath = "/health", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: urlPath,
        method,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

describe("unix SO_PEERCRED", () => {
  it("reads the connecting pid and uid", async () => {
    const sock = path.join(os.tmpdir(), `idc-peercred-${process.pid}.sock`);
    try {
      fs.unlinkSync(sock);
    } catch {
      /* fresh */
    }
    const creds = [];
    const server = http.createServer((req, res) => {
      creds.push(unixPeerCred(req.socket));
      res.end("ok");
    });
    await new Promise((resolve, reject) => {
      server.listen(sock, resolve);
      server.once("error", reject);
    });
    await unixRequest(sock);
    await new Promise((resolve) => server.close(resolve));
    try {
      fs.unlinkSync(sock);
    } catch {
      /* gone */
    }
    assert.equal(creds[0].pid, process.pid);
    assert.equal(creds[0].uid, process.getuid());
  });

  it("denies a same-uid caller whose cmdline is not allowlisted", () => {
    const cred = { pid: process.pid, uid: process.getuid(), gid: process.getgid() };
    assert.equal(callerAllowed(cred, { allowPids: new Set([1]) }), false);
  });
});

describe("sidecar caller lock", () => {
  it("rejects mutating unix calls from a non-allowlisted cmdline", async () => {
    const sock = path.join(os.tmpdir(), `idc-lock-${process.pid}.sock`);
    const svc = createAuthServer({
      host: "127.0.0.1",
      port: 0,
      token: "test-token",
      peerCheck: true,
      allowPids: new Set(),
    });
    await svc.listenUnix({ socketPath: sock, retries: 1, delayMs: 0 });
    try {
      const res = await unixRequest(sock, {
        method: "POST",
        urlPath: "/v1/login_server",
        headers: {
          authorization: "Bearer test-token",
          "content-type": "application/json",
          host: "localhost",
        },
        body: "{}",
      });
      assert.equal(res.status, 403);
      const body = JSON.parse(res.body);
      assert.equal(body.code, "SIDECAR_CALLER_DENIED");
    } finally {
      await svc.close();
      try {
        fs.unlinkSync(sock);
      } catch {
        /* gone */
      }
    }
  });
});
