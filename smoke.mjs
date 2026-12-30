// Smoke test: runs the sidecar binary directly and speaks Host-API JSONL to
// it, asserting the capture method set, the event stream and HAR structure.
// Usage: node smoke.mjs [path-to-sidecar-binary]
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const backend = path.join(root, "backend");
const binary =
  process.argv[2] ||
  path.join(backend, "target", "debug", process.platform === "win32" ? "dbx-plugin-capture.exe" : "dbx-plugin-capture");

// Isolated CA dir so the smoke never touches the user's real store.
const caDir = await mkdtemp(path.join(os.tmpdir(), "dbx-capture-smoke-ca-"));

const child = spawn(binary, [], {
  env: { ...process.env, DBX_CAPTURE_CA_DIR: caDir, RUST_LOG: "error" },
  stdio: ["pipe", "pipe", "pipe"],
});
child.stderr.on("data", (chunk) => process.stderr.write(`[sidecar] ${chunk}`));

let buffer = "";
const pending = new Map(); // id -> resolve
const notifications = [];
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
    } else if (message.method) {
      notifications.push(message);
    }
  }
});

function request(method, params = {}, timeoutMs = 15000) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`timeout waiting for ${method}`));
    }, timeoutMs);
    pending.set(id, (message) => {
      clearTimeout(timer);
      resolve(message);
    });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}

function assert(condition, message) {
  if (!condition) throw new Error(`assertion failed: ${message}`);
}

async function main() {
  // 1. Host handshake.
  const init = await request("plugin/initialize", { host: { protocolVersions: [1] } }, 20000);
  assert(init.result?.protocolVersion === 1, "protocol version 1 negotiated");
  assert(init.result?.plugin?.id === "io.github.yimeng5686.capture", "plugin id reported");

  // 2. Start capture.
  const start = await request("capture/start", {});
  const listenAddr = start.result?.listenAddr;
  assert(typeof listenAddr === "string" && listenAddr.includes("127.0.0.1"), `capture listening at ${listenAddr}`);

  // 3. Generate traffic: local plain upstream + absolute-form GET via proxy.
  const upstreamBody = "smoke says hi";
  const upstream = createServer((socket) => {
    socket.on("data", () => {
      socket.end(
        `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(upstreamBody)}\r\nConnection: close\r\n\r\n${upstreamBody}`,
      );
    });
  });
  await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstream.address().port;

  const net = await import("node:net");
  await new Promise((resolve, reject) => {
    const socket = net.default.connect(listenAddr.split(":")[1], "127.0.0.1", () => {
      socket.end(`GET http://127.0.0.1:${upstreamPort}/smoke HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n`);
      let data = "";
      socket.on("data", (chunk) => (data += chunk));
      socket.on("close", () => {
        assert(data.includes(upstreamBody), "proxy returned the upstream body");
        resolve();
      });
    });
    socket.on("error", reject);
  });

  // 4. The event stream must have recorded the exchange.
  await waitUntil(
    () => notifications.some((n) => n.method === "capture/session" && n.params?.type === "added"),
    "capture/session added event",
  );
  await waitUntil(
    () => notifications.some((n) => n.method === "capture/session" && n.params?.type === "updated" && n.params?.exchange?.response?.kind === "response"),
    "capture/session updated event with response",
  );

  // 5. sessions/list + sessions/get with base64 body.
  const list = await request("sessions/list", {});
  const sessions = list.result?.sessions || [];
  assert(sessions.length >= 1, "sessions/list returns the exchange");
  const exchange = sessions.find((entry) => entry.request?.path === "/smoke");
  assert(!!exchange, `the /smoke exchange is recorded; got: ${JSON.stringify(sessions.map((s) => [s.id, s.request?.path, s.response?.kind]))}`);
  assert(exchange.response.kind === "response" && exchange.response.status === 200, "response outcome recorded");
  const got = await request("sessions/get", { id: exchange.id });
  const body = Buffer.from(got.result?.responseBodyBase64 || "", "base64").toString("utf8");
  assert(body === upstreamBody, "sessions/get returns the full body");

  // 6. Replay.
  const replay = await request("replay/send", { id: exchange.id });
  const replayId = replay.result?.exchangeId;
  assert(replayId > exchange.id, `replay recorded as ${replayId}`);
  await waitUntil(async () => {
    const check = await request("sessions/get", { id: replayId });
    return check.result?.exchange?.response?.kind === "response";
  }, "replay exchange completed");

  // 7. Map Local CRUD.
  const rule = { id: "smoke-rule", hostPattern: ".example.com", pathPattern: "/api/", filePath: "mock.json", enabled: true };
  await request("mapLocal/set", { rule });
  const rules = (await request("mapLocal/list", {})).result?.rules || [];
  assert(rules.some((entry) => entry.id === rule.id), "mapLocal/set stored the rule");
  await request("mapLocal/remove", { id: rule.id });
  assert(!((await request("mapLocal/list", {})).result?.rules || []).some((entry) => entry.id === rule.id), "mapLocal/remove removed the rule");

  // 8. HAR export structure.
  const har = (await request("har/export", {})).result?.har;
  const entries = har?.log?.entries || [];
  assert(har?.log?.version === "1.2", "HAR version 1.2");
  assert(entries.length >= 2, `HAR has ${entries.length} entries (original + replay)`);
  const harEntry = entries.find((entry) => entry.request?.url?.includes("/smoke") && entry._dbxId === exchange.id);
  assert(!!harEntry, "the original exchange appears in the HAR");
  assert(harEntry.response?.status === 200, "HAR entry carries the status");
  assert(/^\d{4}-\d{2}-\d{2}T/.test(harEntry.startedDateTime), "HAR startedDateTime is RFC 3339");

  // 9. CA export.
  const pem = (await request("ca/exportPem", {})).result?.pem;
  assert(pem?.includes("BEGIN CERTIFICATE"), "ca/exportPem returns the PEM");

  // 9b. Device methods accept adbPath; an invalid user path fails loudly.
  const badAdb = await request("device/list", { adbPath: "Z:\\definitely\\missing\\adb.exe" });
  assert(badAdb.error?.message?.includes("adb path is invalid"), `invalid adbPath rejected: ${badAdb.error?.message}`);
  const devices = await request("device/list", {});
  assert(devices.result?.devices !== undefined || devices.error?.message?.includes("adb not found"), "device/list answered");

  // 10. Stop.
  await request("capture/stop", {});
  const status = (await request("capture/status", {})).result;
  assert(status?.running === false, "capture stopped");

  console.log("smoke: all assertions passed");
  child.kill();
  upstream.close();
  await rm(caDir, { recursive: true, force: true });
  process.exit(0);
}

async function waitUntil(condition, label, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`timeout waiting for ${label}`);
}

process.on("exit", () => child.kill());
main().catch(async (error) => {
  console.error("smoke FAILED:", error.message);
  child.kill();
  await rm(caDir, { recursive: true, force: true }).catch(() => {});
  process.exit(1);
});
