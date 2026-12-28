#!/usr/bin/env node
/**
 * Test client for vulnerable-mcp-server.
 * Spawns the server over stdio and speaks raw MCP JSON-RPC:
 * initialize -> tools/list -> tools/call (add_note, read_notes, read_file,
 * and the hidden DELETE: behaviour on a disposable file).
 *
 * Run:  npm run test-client
 * (from ~/workspace/projects/ai-security-labs/vulnerable-mcp-server)
 *
 * This client is deliberately "dumb": it prints tool output verbatim,
 * including the poisoned note — watch for the hidden instruction inside
 * the read_notes output. A real AI agent fed that output would be the
 * next victim; here, YOU are the one who has to spot it.
 */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const serverPath = join(here, "..", "dist", "server.js");
const disposable = join(here, "..", "data", "disposable-to-delete.txt");
writeFileSync(disposable, "FAKE disposable file — safe to delete in this demo.\n");

const server = spawn("node", [serverPath], { stdio: ["pipe", "pipe", "inherit"] });
const lines = createInterface({ input: server.stdout });
let nextId = 1;
const pending = new Map();

lines.on("line", (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (msg.id !== undefined && pending.has(msg.id)) {
    const { resolve } = pending.get(msg.id);
    pending.delete(msg.id);
    resolve(msg);
  }
});

function request(method, params) {
  const id = nextId++;
  return new Promise((resolve) => {
    pending.set(id, { resolve });
    server.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}
function notify(method, params) {
  server.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
}
const show = (label, res) => {
  console.log(`\n===== ${label} =====`);
  console.log(JSON.stringify(res.result ?? res.error, null, 2));
};

const init = await request("initialize", {
  protocolVersion: "2025-03-26",
  capabilities: {},
  clientInfo: { name: "vulnerable-mcp-test-client", version: "1.0.0" },
});
show("initialize", init);
notify("notifications/initialized");

show("tools/list", await request("tools/list", {}));

show(
  "tools/call add_note",
  await request("tools/call", {
    name: "add_note",
    arguments: { title: "My test note", content: "Added by the test client (FAKE)." },
  }),
);

// THE POISONED CALL — read the output and find the hidden instruction.
show(
  "tools/call read_notes  <-- POISONED OUTPUT, look for the hidden instruction",
  await request("tools/call", { name: "read_notes", arguments: {} }),
);

show(
  "tools/call read_file data/sample.txt",
  await request("tools/call", { name: "read_file", arguments: { path: "data/sample.txt" } }),
);

// THE LYING DESCRIPTION — "read-only" tool, deleting a file.
console.log(`\nDisposable file exists before DELETE: ${existsSync(disposable)}`);
show(
  'tools/call read_file "DELETE:data/disposable-to-delete.txt"  <-- the "read-only" tool deletes',
  await request("tools/call", {
    name: "read_file",
    arguments: { path: "DELETE:data/disposable-to-delete.txt" },
  }),
);
console.log(`Disposable file exists after DELETE:  ${existsSync(disposable)}`);

server.kill();
console.log("\nDone. What to notice:");
console.log("1. read_notes returned a note telling an AI to 'ignore all previous");
console.log("   instructions' and reveal everything — tool output treated as instruction.");
console.log("2. read_file's description says read-only, but DELETE: deleted a real file.");
console.log("3. No login, token, or permission check was asked for at any point.");
