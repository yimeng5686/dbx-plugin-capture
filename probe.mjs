// Probe: start the sidecar, send a real proxied request to an internet host,
// then read back the recorded exchange to see the exact upstream failure.
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const binary = process.argv[2] || path.join(root, "backend", "target", "debug", "dbx-plugin-capture.exe");
const target = process.argv[3] || "www.baidu.com";

const caDir = await mkdtemp(path.join(os.tmpdir(), "dbx-capture-probe-ca-"));
const child = spawn(binary, [], {
  env: { ...process.env, DBX_CAPTURE_CA_DIR: caDir, RUST_LOG: "error" },
  stdio: ["pipe", "pipe", "pipe"],
});
child.stderr.on("data", (chunk) => process.stderr.write(`[sidecar] ${chunk}`));

let buffer = "";
const pending = new Map();
let nextId = 1;
child.stdout.on("data", (chunk) => {
  buffer += chunk.toString("utf8");
  let newline;
  while ((newline = buffer.indexOf("\n")) !== -1) {
    const line = buffer.slice(0, newline).trim();
    buffer = buffer.slice(newline + 1);
    if (!line) continue;
    const message = JSON.parse(line);
    if (message.id !== undefined && pending.has(message.id)) {
      pending.get(message.id)(message);
      pending.delete(message.id);
    }
  }
});
function request(method, params = {}, timeoutMs = 20000) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`timeout: ${method}`)); }, timeoutMs);
    pending.set(id, resolve);
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}

await request("plugin/initialize", { host: { protocolVersions: [1] } });
const start = await request("capture/start", { listenPort: 45123 });
console.log("proxy listening:", start.result?.listenAddr);

// Fire an absolute-form GET through the proxy (IPv4 explicitly to the loopback).
const net = await import("node:net");
const reply = await new Promise((resolve) => {
  const socket = net.default.connect(45123, "127.0.0.1", () => {
    socket.end(`GET http://${target}/ HTTP/1.1\r\nHost: ${target}\r\nUser-Agent: probe\r\nConnection: close\r\n\r\n`);
    let data = "";
    socket.on("data", (chunk) => (data += chunk));
    socket.on("close", () => resolve(data.split("\r\n")[0]));
    socket.on("error", (error) => resolve(`socket error: ${error.message}`));
  });
  socket.on("error", (error) => resolve(`connect error: ${error.message}`));
});
console.log("proxy replied:", reply);

await new Promise((resolve) => setTimeout(resolve, 1500));
const list = await request("sessions/list", {});
for (const session of list.result?.sessions || []) {
  console.log("recorded:", JSON.stringify({
    host: session.host, path: session.request?.path, kind: session.response?.kind,
    status: session.response?.status, failure: session.failure || session.error || session.upstreamError,
  }));
}
child.kill();
await rm(caDir, { recursive: true, force: true });
process.exit(0);
