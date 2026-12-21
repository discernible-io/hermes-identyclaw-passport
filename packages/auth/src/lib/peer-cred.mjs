/**
 * Local sidecar caller lock.
 *
 * A stolen sidecar bearer is no longer enough: mutating routes also require
 * the connecting process to be the same UID and an allowlisted local caller
 * (Hermes / identyclaw / idcp, a descendant of the sidecar starter, or an
 * explicit PID list). Unix sockets use SO_PEERCRED; TCP loopback maps the
 * client port through /proc.
 */
import fs from "node:fs";
import koffi from "koffi";

const SOL_SOCKET = 1;
const SO_PEERCRED = 17;
const ALLOWED_CMDLINE = /hermes|identyclaw|idcp\.mjs/i;

let getsockoptFn = null;

function getsockopt() {
  if (getsockoptFn) return getsockoptFn;
  const libc = koffi.load("libc.so.6");
  getsockoptFn = libc.func(
    "int getsockopt(int sockfd, int level, int optname, _Out_ void *optval, _Inout_ uint32_t *optlen)"
  );
  return getsockoptFn;
}

export function sidecarSocketPath({ home, port } = {}) {
  const root =
    home ||
    process.env.IDENTYCLAW_HOME ||
    process.env.HERMES_APP_DIR ||
    process.env.HERMES_HOME ||
    "";
  const dir = root ? `${root.replace(/\/$/, "")}/runtime` : "";
  const name =
    port && Number(port) !== 9910
      ? `identyclaw-auth-${port}.sock`
      : "identyclaw-auth.sock";
  if (dir) return `${dir}/${name}`;
  return `/tmp/${name}`;
}

export function peerCheckEnabled(explicit) {
  if (explicit === true || explicit === false) return explicit;
  const raw = String(process.env.IDENTYCLAW_SIDECAR_PEER_CHECK || "true")
    .trim()
    .toLowerCase();
  return !["0", "false", "no", "off"].includes(raw);
}

function parsePidList(raw) {
  return String(raw || "")
    .split(",")
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n > 0);
}

export function allowedPeerPids() {
  return new Set([
    process.ppid,
    ...parsePidList(process.env.IDENTYCLAW_SIDECAR_PEER_PIDS),
  ]);
}

function readCmdline(pid) {
  try {
    return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").replace(/\0/g, " ");
  } catch {
    return "";
  }
}

function readPpid(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const close = stat.lastIndexOf(")");
    const rest = stat.slice(close + 2).split(" ");
    return Number(rest[1]);
  } catch {
    return 0;
  }
}

export function pidIsDescendantOf(pid, roots) {
  const want = roots instanceof Set ? roots : new Set(roots);
  let current = Number(pid);
  const seen = new Set();
  while (current > 1 && !seen.has(current)) {
    if (want.has(current)) return true;
    seen.add(current);
    current = readPpid(current);
  }
  return false;
}

export function unixPeerCred(socket) {
  const fd = socket?._handle?.fd;
  if (!Number.isInteger(fd) || fd < 0) {
    const err = new Error("unix caller fd unavailable");
    err.code = "PEER_CRED_UNAVAILABLE";
    err.status = 403;
    throw err;
  }
  const buf = Buffer.alloc(12);
  const optlen = [12];
  const rc = getsockopt()(fd, SOL_SOCKET, SO_PEERCRED, buf, optlen);
  if (rc !== 0) {
    const err = new Error("SO_PEERCRED failed");
    err.code = "PEER_CRED_UNAVAILABLE";
    err.status = 403;
    throw err;
  }
  return {
    pid: buf.readInt32LE(0),
    uid: buf.readInt32LE(4),
    gid: buf.readInt32LE(8),
  };
}

function parseProcNetTcp(text, remotePort) {
  const want = Number(remotePort);
  for (const line of String(text || "").split("\n").slice(1)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 10) continue;
    const local = cols[1] || "";
    const portHex = local.split(":")[1];
    if (!portHex) continue;
    if (parseInt(portHex, 16) !== want) continue;
    const inode = cols[9];
    if (inode && inode !== "0") return inode;
  }
  return null;
}

function pidForSocketInode(inode) {
  let proc;
  try {
    proc = fs.readdirSync("/proc");
  } catch {
    return 0;
  }
  const needle = `socket:[${inode}]`;
  for (const name of proc) {
    if (!/^\d+$/.test(name)) continue;
    let fds;
    try {
      fds = fs.readdirSync(`/proc/${name}/fd`);
    } catch {
      continue;
    }
    for (const fd of fds) {
      try {
        if (fs.readlinkSync(`/proc/${name}/fd/${fd}`) === needle) {
          return Number(name);
        }
      } catch {
        /* process exited or fd gone */
      }
    }
  }
  return 0;
}

export function tcpPeerCred(socket) {
  const remotePort = socket?.remotePort;
  if (!remotePort) {
    const err = new Error("tcp caller port unavailable");
    err.code = "PEER_CRED_UNAVAILABLE";
    err.status = 403;
    throw err;
  }
  let inode = null;
  for (const table of ["/proc/net/tcp", "/proc/net/tcp6"]) {
    try {
      inode = parseProcNetTcp(fs.readFileSync(table, "utf8"), remotePort);
    } catch {
      inode = null;
    }
    if (inode) break;
  }
  const pid = inode ? pidForSocketInode(inode) : 0;
  if (!pid) {
    const err = new Error("tcp caller pid unavailable");
    err.code = "PEER_CRED_UNAVAILABLE";
    err.status = 403;
    throw err;
  }
  let uid = -1;
  try {
    const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    const match = status.match(/^Uid:\s+(\d+)/m);
    uid = match ? Number(match[1]) : -1;
  } catch {
    uid = -1;
  }
  return { pid, uid, gid: -1 };
}

export function readPeerCred(req) {
  const socket = req?.socket;
  if (socket && (socket.remoteFamily === undefined || !socket.remoteAddress)) {
    return unixPeerCred(socket);
  }
  if (socket?._handle?.fd != null && !socket.remoteAddress) {
    return unixPeerCred(socket);
  }
  try {
    return unixPeerCred(socket);
  } catch {
    return tcpPeerCred(socket);
  }
}

export function callerAllowed(cred, { allowPids } = {}) {
  const uid = typeof process.getuid === "function" ? process.getuid() : cred.uid;
  if (cred.uid !== uid) return false;
  const roots = allowPids || allowedPeerPids();
  if (pidIsDescendantOf(cred.pid, roots)) return true;
  return ALLOWED_CMDLINE.test(readCmdline(cred.pid));
}

export function assertLocalCaller(req, { allowPids } = {}) {
  const cred = readPeerCred(req);
  if (!callerAllowed(cred, { allowPids })) {
    const err = new Error("sidecar caller is not allowlisted");
    err.code = "SIDECAR_CALLER_DENIED";
    err.status = 403;
    throw err;
  }
  return cred;
}
